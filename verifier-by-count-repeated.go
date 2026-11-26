package main

import (
	"bufio"
	"encoding/csv"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
)

const maxMethods = 16
const methodLength = 10

type method struct {
	Name [methodLength]byte
	Len  uint8
}

var processedRE = regexp.MustCompile(`processed ([0-9]+) insns`)

func measure(w *csv.Writer, version, tracer, target string, count, iteration int) error {
	path := fmt.Sprintf("/objects/%s/%s.o", version, tracer)
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return err
	}
	if tracer == "generictracer" || tracer == "gotracer" {
		ebpfcommon.FixupSpec(spec, false)
	}
	if !ebpfcommon.SupportsJavaHTTP1ReservationCleanup() {
		ebpfcommon.DisableJavaHTTP1Atomics(spec)
	}
	if version == "head" {
		var methods [maxMethods]method
		for i := 0; i < count; i++ {
			s := fmt.Sprintf("M%02d", i)
			if i == 0 {
				s = "PURGE"
			}
			copy(methods[i].Name[:], s)
			methods[i].Len = uint8(len(s))
		}
		if err := spec.Variables["extra_http_methods"].Set(methods); err != nil {
			return err
		}
		if err := spec.Variables["extra_http_method_count"].Set(uint32(count)); err != nil {
			return err
		}
	}
	for name := range spec.Programs {
		if name != target {
			delete(spec.Programs, name)
		}
	}
	for _, m := range spec.Maps {
		if m.Type == ebpf.ProgramArray {
			m.Contents = nil
		}
		m.Pinning = ebpf.PinNone
		if m.MaxEntries == 0 {
			switch m.Type {
			case ebpf.RingBuf:
				m.MaxEntries = uint32(os.Getpagesize())
			case ebpf.SkStorage, ebpf.InodeStorage, ebpf.TaskStorage, ebpf.CgroupStorage:
			default:
				m.MaxEntries = 1
			}
		}
	}
	col, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats, LogSizeStart: 1024 * 1024}})
	if err != nil {
		return err
	}
	defer col.Close()
	names := make([]string, 0, len(col.Programs))
	for name := range col.Programs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := col.Programs[name]
		info, err := p.Info()
		if err != nil {
			return err
		}
		size, err := info.TranslatedSize()
		if err != nil {
			return err
		}
		processed := ""
		if match := processedRE.FindStringSubmatch(p.VerifierLog); len(match) == 2 {
			processed = match[1]
		}
		if err := w.Write([]string{version, tracer, strconv.Itoa(count), name, strconv.Itoa(size / 8), processed, strconv.Itoa(iteration)}); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}
func main() {
	runs := flag.Int("runs", 5, "loads per condition")
	flag.Parse()
	if *runs < 1 {
		panic("runs must be positive")
	}
	w := csv.NewWriter(os.Stdout)
	defer w.Flush()
	_ = w.Write([]string{"version", "tracer", "extra_methods", "program", "translated_insns", "processed_insns", "iteration"})
	f, err := os.Open("/objects/changed_programs.csv")
	if err != nil {
		panic(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		parts := strings.Split(scanner.Text(), ",")
		tracer, target := parts[0], parts[1]
		fmt.Fprintln(os.Stderr, "Loading", tracer, target)
		for _, count := range []int{0, 1, 2, 4, 8, 12, 16} {
			for iteration := 1; iteration <= *runs; iteration++ {
				for _, version := range []string{"base", "head"} {
					if err := measure(w, version, tracer, target, count, iteration); err != nil {
						fmt.Fprintln(os.Stderr, "FAILED", version, tracer, target, count, iteration, err)
					}
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		panic(err)
	}
}
