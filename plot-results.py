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
from matplotlib import font_manager
from matplotlib.lines import Line2D

parser=argparse.ArgumentParser()
parser.add_argument('result_dir', type=Path)
parser.add_argument('--samples', type=int, default=300)
parser.add_argument('--rounds', type=int, default=5)
parser.add_argument('--verifier-runs', type=int, default=5)
args=parser.parse_args()
root=args.result_dir.resolve()
http_dir=root/'http'
micro_dir=root/'micro'
verifier_dir=root/'verifier'
out=root/'charts'
out.mkdir(parents=True,exist_ok=True)
plt.rcParams.update({'axes.unicode_minus':False,'font.size':11,'axes.titlesize':12,'figure.titlesize':16})
blue,orange,red,grey='#2563a6','#dc7920','#c13939','#555e69'
bpf_counts=[0,1,2,4,8,12,16];http_counts=[0,4,8,16]

def read(path):
    with path.open(newline='',encoding='utf-8') as f:return list(csv.DictReader(f))

def percentile(values,p):
    values=sorted(values);i=(len(values)-1)*p;lo=math.floor(i);hi=math.ceil(i)
    return values[lo]+(values[hi]-values[lo])*(i-lo)

def cpu_percent(row):
    start=float(row['epoch_start']);end=start+float(row['seconds'])
    path=http_dir/f"cpu-{row['round']}-{row['variant']}.csv"
    points=[(float(s['epoch_seconds']),float(s['cpu_seconds'])) for s in read(path) if start<=float(s['epoch_seconds'])<=end]
    if len(points)<2:raise RuntimeError(f'CPU samples missing: {path}')
    a,b=points[0],points[-1]
    return 100*(b[1]-a[1])/(b[0]-a[0])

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
    micro[key].append(float(r['ns_per_run']));micro_sample_ids[key].add(int(r['sample']))
for variant in ('base','head'):
    for n in bpf_counts:
        for method in ('GET','UNDEFINED','PURGE'):
            if len(micro[variant,n,method])!=args.samples or micro_sample_ids[variant,n,method]!=set(range(1,args.samples+1)):raise RuntimeError(f'micro samples missing or duplicated: {variant} {n} {method}')
with (micro_dir/'paired-summary.csv').open('w',newline='') as f:
    w=csv.writer(f);w.writerow(['variant','extra_methods','input','samples','mean_ns','p95_batch_ns','p99_batch_ns'])
    for (variant,n,method),values in sorted(micro.items()):w.writerow([variant,n,method,len(values),f'{statistics.mean(values):.3f}',f'{percentile(values,.95):.3f}',f'{percentile(values,.99):.3f}'])
fig,axes=canvas(3,'BPF method detection time')
methods=[('GET','Built-in method · GET'),('UNDEFINED','Unregistered method · UNDEFINED'),('PURGE','First added method · PURGE')]
metrics=[('Mean',statistics.mean,blue),('p95',lambda x:percentile(x,.95),orange),('p99',lambda x:percentile(x,.99),red)]
for ax,(method,title) in zip(axes,methods):
    for metric,calc,color in metrics:
        paired(ax,bpf_counts,[calc(micro['base',n,method]) for n in bpf_counts],[calc(micro['head',n,method]) for n in bpf_counts],color)
    ax.set_title(title);finish(ax,bpf_counts,'Batch mean (ns/call)')
legend(fig,multi=True);save(fig,'01-bpf-detection')

trials=defaultdict(list)
for r in read(http_dir/'http-trials.csv'):
    if int(r['errors']):raise RuntimeError(f"HTTP errors: {r['variant']} {r['mode']}")
    trials[(r['variant'],r['mode'])].append(r)
summary={}
for count in http_counts:
    for version in ('base','head'):
        variant=f'{version}{count}'
        for mode in ('get','mixed'):
            rows=trials[variant,mode]
            if len(rows)!=args.rounds or {int(r['round']) for r in rows}!=set(range(1,args.rounds+1)) or any(int(r['extra_methods'])!=count for r in rows):raise RuntimeError(f'invalid trials: {variant} {mode}')
            print(f'분석 중: {variant} {mode}',file=sys.stderr,flush=True)
            histogram=Counter()
            for r in rows:
                path=http_dir/f"raw-{r['round']}-{variant}-{mode}.csv.gz"
                with gzip.open(path,'rt') as f:histogram.update(map(int,f))
            total=sum(histogram.values());expected=sum(int(r['requests']) for r in rows)
            if total!=expected or not total:raise RuntimeError(f'raw sample mismatch: {variant} {mode}: {total}/{expected}')
            summary[version,count,mode]={'requests':total,'mean_ms':sum(value*freq for value,freq in histogram.items())/total/1e6,'p95_ms':hist_percentile(histogram,total,.95),'p99_ms':hist_percentile(histogram,total,.99),'requests_per_second':statistics.mean(float(r['requests_per_second']) for r in rows),'cpu_pct':statistics.mean(cpu_percent(r) for r in rows)}
with (http_dir/'paired-summary.csv').open('w',newline='') as f:
    w=csv.writer(f);w.writerow(['version','extra_methods','mode','trials','requests','mean_ms','p95_ms','p99_ms','requests_per_second','obi_cpu_pct'])
    for (version,n,mode),d in sorted(summary.items()):w.writerow([version,n,mode,args.rounds,d['requests'],f"{d['mean_ms']:.6f}",f"{d['p95_ms']:.6f}",f"{d['p99_ms']:.6f}",f"{d['requests_per_second']:.2f}",f"{d['cpu_pct']:.2f}"])
modes=[('get','GET 100%'),('mixed','GET 80% + unregistered 20%')]
fig,axes=canvas(2,'HTTP request latency')
for ax,(mode,title) in zip(axes,modes):
    for key,color in [('mean_ms',blue),('p95_ms',orange),('p99_ms',red)]:
        paired(ax,http_counts,[summary['base',n,mode][key] for n in http_counts],[summary['head',n,mode][key] for n in http_counts],color)
    ax.set_title(title);finish(ax,http_counts,'Latency (ms)')
legend(fig,multi=True);save(fig,'02-http-latency')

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
