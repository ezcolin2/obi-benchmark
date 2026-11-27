// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0
package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: bpf-runtime enable | PID")
	}
	if os.Args[1] == "enable" {
		stats, err := ebpf.EnableStats(unix.BPF_STATS_RUN_TIME)
		if err != nil {
			log.Fatal(err)
		}
		defer stats.Close()
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
		fmt.Println("READY")
		<-stop
		return
	}

	pid, err := strconv.Atoi(os.Args[1])
	if err != nil || pid < 1 {
		log.Fatal("invalid PID")
	}
	directory := fmt.Sprintf("/proc/%d/fdinfo", pid)
	entries, err := os.ReadDir(directory)
	if err != nil {
		log.Fatal(err)
	}
	ids := make(map[ebpf.ProgramID]bool)
	for _, entry := range entries {
		data, err := os.ReadFile(directory + "/" + entry.Name())
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			log.Fatal(err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			idText, found := strings.CutPrefix(line, "prog_id:")
			if !found {
				continue
			}
			id, err := strconv.ParseUint(strings.TrimSpace(idText), 10, 32)
			if err != nil {
				log.Fatal(err)
			}
			ids[ebpf.ProgramID(id)] = true
		}
	}
	if len(ids) == 0 {
		log.Fatal("no BPF program descriptors found in OBI")
	}
	for id := range ids {
		program, err := ebpf.NewProgramFromID(id)
		if err != nil {
			log.Fatal(err)
		}
		stats, err := program.Stats()
		program.Close()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%d,%d,%d\n", id, stats.Runtime.Nanoseconds(), stats.RunCount)
	}
}
