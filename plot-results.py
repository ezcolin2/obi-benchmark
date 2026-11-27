#!/usr/bin/env python3
import csv
import gzip
import math
import statistics
import sys
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D

parser=argparse.ArgumentParser()
parser.add_argument('result_dir', type=Path)
parser.add_argument('--samples', type=int, default=300)
parser.add_argument('--rounds', type=int, default=5)
parser.add_argument('--verifier-runs', type=int, default=5)
args=parser.parse_args()
root=args.result_dir.resolve()
micro_dir=root/'micro'
verifier_dir=root/'verifier'
out=root/'charts'
out.mkdir(parents=True,exist_ok=True)
plt.rcParams.update({'axes.unicode_minus':False,'font.size':11,'axes.titlesize':12,'figure.titlesize':16})
blue,orange,red,grey='#2563a6','#dc7920','#c13939','#555e69'
bpf_counts = [0, 1, 2, 4, 8, 12, 16]
http_counts = [0, 4, 8, 16]
workloads = [
    ('http', 'get', 'HTTP · GET 100%'),
    ('http', 'mixed', 'HTTP · GET 80% + unregistered 20%'),
    ('http', 'unregistered', 'HTTP · unregistered 100%'),
    ('redis', 'get', 'Redis · GET'),
    ('mysql', 'get', 'MySQL · SELECT'),
]

def read(path):
    with path.open(newline='',encoding='utf-8') as f:return list(csv.DictReader(f))

def percentile(values,p):
    values=sorted(values);i=(len(values)-1)*p;lo=math.floor(i);hi=math.ceil(i)
    return values[lo]+(values[hi]-values[lo])*(i-lo)

def hist_percentile(hist,total,p):
    position=(total-1)*p;lo=math.floor(position);hi=math.ceil(position);found=[];seen=0
    for value,count in sorted(hist.items()):
        nxt=seen+count
        if seen<=lo<nxt:found.append(value)
        if seen<=hi<nxt:found.append(value);break
        seen=nxt
    return (found[0]+(found[1]-found[0])*(position-lo))/1e6

def canvas(n,title):
    fig,axes=plt.subplots(1,n,figsize=(6*n,4.9),squeeze=False,constrained_layout=True)
    fig.suptitle(title,fontweight='bold')
    return fig,axes[0]

def finish(ax,counts,ylabel):
    ax.set_xlabel('Additional method count');ax.set_ylabel(ylabel);ax.set_xticks(counts)
    top=ax.get_ylim()[1];ax.set_ylim(0,top*1.08);ax.grid(axis='y',alpha=.2)
    ax.spines[['top','right']].set_visible(False)

def share_scale(axes):
    upper = max(ax.get_ylim()[1] for ax in axes)
    for ax in axes:
        ax.set_ylim(0, upper)

def legend(fig,multi=False):
    if multi:handles=[Line2D([0],[0],color=blue,lw=2,label='Mean'),Line2D([0],[0],color=orange,lw=2,label='p95'),Line2D([0],[0],color=red,lw=2,label='p99')]
    else:handles=[]
    handles += [Line2D([0],[0],color=blue,lw=2,marker='o',label='Modified'),Line2D([0],[0],color=blue,lw=2,marker='o',ls='--',label='Baseline')]
    fig.legend(handles=handles,loc='outside lower center',ncols=len(handles),frameon=False)

def paired(ax,counts,base,head,color):
    ax.plot(counts,head,color=color,lw=2,marker='o',ms=4)
    ax.plot(counts,base,color=color,lw=1.7,ls='--',marker='o',ms=4,alpha=.7)

def save(fig,name):
    fig.savefig(out/f'{name}.png',dpi=150);fig.savefig(out/f'{name}.svg');plt.close(fig)

micro=defaultdict(list);micro_sample_ids=defaultdict(set)
for r in read(micro_dir/'results.csv'):
    key=(r['variant'],int(r['extra_methods']),r['input'])
    micro[key].append((int(r['sample']), float(r['ns_per_run'])));micro_sample_ids[key].add(int(r['sample']))
for variant in ('base','head'):
    for n in bpf_counts:
        for method in ('GET','UNDEFINED','PURGE','redis','mysql'):
            if len(micro[variant,n,method])!=args.samples or micro_sample_ids[variant,n,method]!=set(range(1,args.samples+1)):raise RuntimeError(f'micro samples missing or duplicated: {variant} {n} {method}')
micro = {key: [value for _, value in sorted(samples)] for key, samples in micro.items()}
for variant in ('base', 'head'):
    for count in bpf_counts:
        get = micro[variant, count, 'GET']
        unregistered = micro[variant, count, 'UNDEFINED']
        micro[variant, count, 'mixed'] = [0.8 * g + 0.2 * u for g, u in zip(get, unregistered)]
with (micro_dir/'paired-summary.csv').open('w', newline='') as file:
    writer = csv.writer(file)
    writer.writerow(['variant','extra_methods','input','samples','mean_ns','p95_batch_ns','p99_batch_ns'])
    for (variant, count, method), values in sorted(micro.items()):
        writer.writerow([variant, count, method, len(values), statistics.mean(values),
                         percentile(values, .95), percentile(values, .99)])

metrics = [(statistics.mean, blue), (lambda x: percentile(x, .95), orange),
           (lambda x: percentile(x, .99), red)]
fig, axes = canvas(len(workloads), 'BPF method detection time')
for ax, method, (_, _, title) in zip(axes, ['GET', 'mixed', 'UNDEFINED', 'redis', 'mysql'], workloads):
    for calc, color in metrics:
        paired(ax, bpf_counts, [calc(micro['base', n, method]) for n in bpf_counts],
               [calc(micro['head', n, method]) for n in bpf_counts], color)
    ax.set_title(title)
    finish(ax, bpf_counts, 'Batch mean (ns/call)')
share_scale(axes)
legend(fig, multi=True)
save(fig, '01-bpf-detection')

def snapshot(path):
    with path.open(newline='', encoding='utf-8') as file:
        return {int(program): (int(runtime), int(calls))
                for program, runtime, calls in csv.reader(file)}

def runtime_delta(directory, trial):
    prefix = f"{trial['round']}-{trial['variant']}-{trial['mode']}"
    before = snapshot(directory/f'{prefix}-before.csv')
    after = snapshot(directory/f'{prefix}-after.csv')
    if not before or before.keys() != after.keys():
        raise RuntimeError(f'BPF program set changed during {directory.name}/{prefix}')
    runtime = calls = 0
    for program, (start_time, start_calls) in before.items():
        end_time, end_calls = after[program]
        if end_time < start_time or end_calls < start_calls:
            raise RuntimeError(f'BPF counters decreased for program {program}')
        runtime += end_time - start_time
        calls += end_calls - start_calls
    if not runtime or not calls:
        raise RuntimeError(f'No BPF runtime recorded during {directory.name}/{prefix}')
    return runtime, calls

summary = {}
for protocol in ('http', 'redis', 'mysql'):
    directory = root/protocol
    trials = defaultdict(list)
    for row in read(root/f'{protocol}-trials.csv'):
        if int(row['errors']):
            raise RuntimeError(f"Request errors: {protocol} {row['variant']} {row['mode']}")
        trials[row['variant'], row['mode']].append(row)

    for count in http_counts:
        for version in ('base', 'head'):
            variant = f'{version}{count}'
            for _, mode, _ in (item for item in workloads if item[0] == protocol):
                rows = trials[variant, mode]
                if (len(rows) != args.rounds or
                        {int(row['round']) for row in rows} != set(range(1, args.rounds+1)) or
                        any(int(row['extra_methods']) != count for row in rows)):
                    raise RuntimeError(f'invalid trials: {protocol} {variant} {mode}')
                histogram = Counter()
                runtime = calls = 0
                for row in rows:
                    path = directory/f"raw-{row['round']}-{variant}-{mode}.csv.gz"
                    with gzip.open(path, 'rt') as file:
                        histogram.update(map(int, file))
                    runtime_ns, run_count = runtime_delta(directory, row)
                    runtime += runtime_ns
                    calls += run_count
                total = sum(histogram.values())
                expected = sum(int(row['requests']) for row in rows)
                if total != expected or not total:
                    raise RuntimeError(f'raw sample mismatch: {protocol} {variant} {mode}: {total}/{expected}')
                summary[protocol, version, count, mode] = {
                    'requests': total,
                    'mean_ms': sum(value*freq for value, freq in histogram.items())/total/1e6,
                    'p95_ms': hist_percentile(histogram, total, .95),
                    'p99_ms': hist_percentile(histogram, total, .99),
                    'requests_per_second': total/sum(float(row['seconds']) for row in rows),
                    'bpf_ns_per_op': runtime/total,
                    'bpf_calls_per_op': calls/total,
                }

with (root/'request-summary.csv').open('w', newline='') as file:
    writer = csv.DictWriter(file, fieldnames=[
        'protocol', 'version', 'extra_methods', 'mode', 'trials', 'requests',
        'mean_ms', 'p95_ms', 'p99_ms', 'requests_per_second',
        'bpf_ns_per_op', 'bpf_calls_per_op',
    ])
    writer.writeheader()
    for (protocol, version, count, mode), values in sorted(summary.items()):
        writer.writerow(dict(protocol=protocol, version=version, extra_methods=count,
                             mode=mode, trials=args.rounds, **values))

for stem, title, unit, lines in [
    ('02-request-latency', 'Client request latency', 'Latency (ms)',
     [('mean_ms', blue), ('p95_ms', orange), ('p99_ms', red)]),
    ('03-bpf-runtime', 'BPF runtime per request', 'BPF runtime (ns/op)', [('bpf_ns_per_op', blue)]),
]:
    fig, axes = canvas(len(workloads), title)
    for ax, (protocol, mode, workload) in zip(axes, workloads):
        for key, color in lines:
            paired(ax, http_counts,
                   [summary[protocol, 'base', n, mode][key] for n in http_counts],
                   [summary[protocol, 'head', n, mode][key] for n in http_counts], color)
        ax.set_title(workload)
        finish(ax, http_counts, unit)
    share_scale(axes)
    legend(fig, multi=len(lines) > 1)
    save(fig, stem)

ver=read(verifier_dir/'verifier.csv');v=defaultdict(list)
for r in ver:v[(r['version'],r['tracer'],r['program'],int(r['extra_methods']))].append(r)
for key,items in v.items():
    if len(items)!=args.verifier_runs or {int(item['iteration']) for item in items}!=set(range(1,args.verifier_runs+1)):
        raise RuntimeError(f'verifier runs missing or duplicated: {key}')
with (verifier_dir/'paired-summary.csv').open('w',newline='') as f:
    w=csv.writer(f);w.writerow(['version','tracer','program','extra_methods','runs','translated_mean','translated_p95','translated_p99','processed_mean','processed_p95','processed_p99'])
    for (version,tracer,program,n),items in sorted(v.items()):
        translated=[int(item['translated_insns']) for item in items];processed=[int(item['processed_insns']) for item in items]
        w.writerow([version,tracer,program,n,len(items),statistics.mean(translated),percentile(translated,.95),percentile(translated,.99),statistics.mean(processed),percentile(processed,.95),percentile(processed,.99)])
programs=[('generictracer','obi_socket_flt_buf','Generic tracer\nSocket filter'),('gotracer','obi_handle_buf_with_args','Go tracer\nBuffer processing'),('tpinjector','obi_packet_extender','TP injector\nPacket processing')]
for number,title,key,unit in [('05','Loaded BPF program size','translated_insns','Translated instructions'),('06','BPF verifier workload','processed_insns','Processed instructions')]:
    fig,axes=canvas(3,title)
    for ax,(tracer,name,subtitle) in zip(axes,programs):
        paired(ax,bpf_counts,[statistics.mean(int(r[key]) for r in v['base',tracer,name,n]) for n in bpf_counts],[statistics.mean(int(r[key]) for r in v['head',tracer,name,n]) for n in bpf_counts],blue)
        ax.set_title(subtitle);finish(ax,bpf_counts,unit)
    legend(fig);save(fig,f'{number}-'+('bpf-instructions' if number=='05' else 'verifier-instructions'))
print(out)
