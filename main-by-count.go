// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/cilium/ebpf"
)

const (
	maxMethods   = 16
	methodLength = 10
)

type method struct {
	Name [methodLength]byte
	Len  uint8
}
type variant struct {
	name         string
	size         int
	col          *ebpf.Collection
	instructions int
	processed    string
}

var processedPattern = regexp.MustCompile(`processed ([0-9]+) insns`)

func load(path, name string, size int) variant {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		log.Fatal(err)
	}
	if name == "head" {
		var methods [maxMethods]method
		for i := 0; i < size; i++ {
			text := fmt.Sprintf("M%02d", i)
			if i == 0 {
				text = "PURGE"
			}
			copy(methods[i].Name[:], text)
			methods[i].Len = uint8(len(text))
		}
		if err := spec.Variables["extra_http_methods"].Set(methods); err != nil {
			log.Fatal(err)
		}
		if err := spec.Variables["extra_http_method_count"].Set(uint32(size)); err != nil {
			log.Fatal(err)
		}
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
		if m.MaxEntries == 0 && m.Type != ebpf.SkStorage {
			m.MaxEntries = 1
		}
	}
	col, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats}})
	if err != nil {
		log.Fatal(err)
	}
	program := col.Programs["detect"]
	info, err := program.Info()
	if err != nil {
		log.Fatal(err)
	}
	sizeBytes, err := info.TranslatedSize()
	if err != nil {
		log.Fatal(err)
	}
	processed := "unavailable"
	if match := processedPattern.FindStringSubmatch(program.VerifierLog); len(match) == 2 {
		processed = match[1]
	}
	return variant{name, size, col, sizeBytes / 8, processed}
}

func main() {
	repeat := flag.Int("repeat", 100000, "executions per sample")
	objects := flag.String("objects", "/bench/work", "directory containing base.o and head.o")
	samples := flag.Int("samples", 7, "samples per input and variant")
	flag.Parse()
	if *repeat < 1 || *samples < 1 {
		log.Fatal("repeat and samples must be positive")
	}
	variants := []variant{}
	for _, n := range []int{0, 1, 2, 4, 8, 12, 16} {
		variants = append(variants, load(filepath.Join(*objects, "base.o"), "base", n), load(filepath.Join(*objects, "head.o"), "head", n))
	}
	defer func() {
		for _, v := range variants {
			v.col.Close()
		}
	}()
	writer := csv.NewWriter(os.Stdout)
	defer writer.Flush()
	_ = writer.Write([]string{"variant", "extra_methods", "input", "sample", "ns_per_run", "translated_insns", "processed_insns", "repeat"})
	cases := []struct{ name, payload string }{{"GET", "GET /x HTTP/1.1"}, {"UNDEFINED", "UNDEFINED /x HTTP/1.1"}, {"PURGE", "PURGE /x HTTP/1.1"}, {"redis", "*2\r\n$3\r\nGET\r\n$9\r\nbenchmark\r\n"}, {"mysql", "\x09\x00\x00\x00\x03SELECT 1"}}
	for sample := 1; sample <= *samples; sample++ {
		for _, c := range cases {
			for _, v := range variants {
				data := append(make([]byte, 14), []byte(c.payload)...)
				expected := uint32(0)
				if c.name == "GET" || (c.name == "PURGE" && v.name == "head" && v.size > 0) {
					expected = 1
				}
				ret, _, err := v.col.Programs["detect"].Test(data)
				if err != nil || ret != expected {
					log.Fatalf("%s/%d/%s: result %d, expected %d: %v", v.name, v.size, c.name, ret, expected, err)
				}
				ret, elapsed, err := v.col.Programs["detect"].Benchmark(data, *repeat, nil)
				if err != nil || ret != expected {
					log.Fatalf("benchmark %s/%d/%s: result %d, expected %d: %v", v.name, v.size, c.name, ret, expected, err)
				}
				_ = writer.Write([]string{v.name, strconv.Itoa(v.size), c.name, strconv.Itoa(sample), strconv.FormatInt(elapsed.Nanoseconds(), 10), strconv.Itoa(v.instructions), v.processed, strconv.Itoa(*repeat)})
				writer.Flush()
				if err := writer.Error(); err != nil {
					log.Fatal(err)
				}
			}
		}
	}
}
