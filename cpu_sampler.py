#!/usr/bin/env python3
import csv
import os
import signal
import sys
import time

pid = int(sys.argv[1])
path = sys.argv[2]
clock_ticks = os.sysconf('SC_CLK_TCK')
running = True

def stop(_signum, _frame):
    global running
    running = False

signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
with open(path, 'w', newline='', encoding='utf-8') as file:
    writer = csv.writer(file)
    writer.writerow(['epoch_seconds', 'cpu_seconds'])
    while running:
        try:
            with open(f'/proc/{pid}/stat', encoding='utf-8') as stat_file:
                stat = stat_file.read()
            fields = stat[stat.rfind(')') + 2:].split()
            cpu_seconds = (int(fields[11]) + int(fields[12])) / clock_ticks
        except (FileNotFoundError, ProcessLookupError):
            break
        writer.writerow([f'{time.time():.6f}', f'{cpu_seconds:.6f}'])
        file.flush()
        time.sleep(0.5)
