import csv, io
from collections import defaultdict

def analyze_traffic(raw, bandwidth=100, latency_limit=200, packet_limit=10000, bucket_capacity=5000, refill_rate=1000):
    rows, errors = [], []
    for n, row in enumerate(csv.reader(io.StringIO(raw or "")), 1):
        if not row or not any(x.strip() for x in row): continue
        if n == 1 and row[0].strip().lower() in ("source", "src"): continue
        if len(row) != 7:
            errors.append(f"Line {n}: expected Source,Destination,Packets,Bytes,DurationSeconds,LatencyMs,Protocol."); continue
        src,dst,ps,bs,ds,ls,proto=[x.strip() for x in row]
        try:
            p,b,d,l=int(ps),int(bs),float(ds),float(ls)
            if not src or not dst or p<0 or b<0 or d<=0 or l<0: raise ValueError()
        except ValueError:
            errors.append(f"Line {n}: invalid names or numeric values."); continue
        rows.append(dict(source=src,destination=dst,packets=p,bytes=b,duration=d,latency=l,protocol=proto or "Unknown"))
    packets=sum(x["packets"] for x in rows); byte_count=sum(x["bytes"] for x in rows)
    duration=sum(x["duration"] for x in rows); avg_latency=sum(x["latency"] for x in rows)/len(rows) if rows else 0
    throughput=byte_count*8/duration/1e6 if duration else 0
    cap=max(float(bandwidth),.001); utilization=throughput/cap*100
    src_packets,src_bytes=defaultdict(int),defaultdict(int)
    for x in rows: src_packets[x["source"]]+=x["packets"]; src_bytes[x["source"]]+=x["bytes"]
    vals=sorted(src_bytes.values()); med=vals[len(vals)//2] if vals else 0
    devs=sorted(abs(v-med) for v in vals); mad=devs[len(devs)//2] if devs else 0
    cutoff=max(med*2,med+3*mad)
    anomalies=[{"source":s,"reason":"Unusually high bytes compared with other supplied sources."} for s,b in sorted(src_bytes.items(),key=lambda x:x[1],reverse=True) if len(src_bytes)>=3 and b>cutoff and b>0]
    if avg_latency>float(latency_limit): anomalies.append({"source":"Network","reason":f"Average latency {avg_latency:.1f} ms exceeds threshold {float(latency_limit):.1f} ms."})
    floods=[{"source":s,"packets":p} for s,p in sorted(src_packets.items(),key=lambda x:x[1],reverse=True) if p>int(packet_limit)]
    bc=max(int(bucket_capacity),1); rate=max(int(refill_rate),1)
    return dict(rows=rows,errors=errors,flow_count=len(rows),total_packets=packets,total_bytes=byte_count,avg_latency=avg_latency,throughput_mbps=throughput,bandwidth_mbps=cap,utilization=utilization,source_count=len(src_packets),anomalies=anomalies,flood_sources=floods,token=dict(admitted=min(packets,bc),dropped=max(packets-bc,0),capacity=bc,rate=rate),leaky=dict(drained=min(packets,rate),queued=min(max(packets-rate,0),bc),dropped=max(packets-rate-bc,0),capacity=bc,rate=rate))
