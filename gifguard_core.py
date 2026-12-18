
from pathlib import Path
import numpy as np
from PIL import Image, ImageSequence

def valid_signature(b): return b.startswith((b"GIF87a",b"GIF89a"))
def entropy(data):
    if not data: return 0.0
    c=np.bincount(np.frombuffer(data,dtype=np.uint8),minlength=256); p=c[c>0]/len(data)
    return float(-(p*np.log2(p)).sum())
def parse_blocks(data):
    o=dict(trailer_found=0,trailer_offset=-1,trailing_data_bytes=0,unknown_block_count=0,
           malformed_block=0,comment_extension_bytes=0,application_extension_bytes=0,global_color_table_size=0)
    if len(data)<13 or not valid_signature(data): o["malformed_block"]=1; return o
    pk=data[10]
    if pk&128:o["global_color_table_size"]=3*(2**((pk&7)+1))
    pos=13+o["global_color_table_size"]
    def subs(pos):
        total=0
        while True:
            if pos>=len(data):return pos,total,False
            n=data[pos];pos+=1
            if n==0:return pos,total,True
            if pos+n>len(data):return len(data),total+max(0,len(data)-pos),False
            total+=n;pos+=n
    while pos<len(data):
        m=data[pos]
        if m==0x3B:o["trailer_found"]=1;o["trailer_offset"]=pos;o["trailing_data_bytes"]=len(data)-pos-1;break
        if m==0x21:
            if pos+2>=len(data):o["malformed_block"]=1;break
            lab=data[pos+1];pos+=2
            if lab==0xF9:
                if pos>=len(data) or data[pos]!=4 or pos+6>len(data):o["malformed_block"]=1;break
                pos+=6
            elif lab in (0xFE,0xFF):
                if lab==0xFF:
                    if pos>=len(data):o["malformed_block"]=1;break
                    n=data[pos]
                    if pos+1+n>len(data):o["malformed_block"]=1;break
                    pos+=1+n
                pos,total,ok=subs(pos);o["comment_extension_bytes" if lab==0xFE else "application_extension_bytes"]+=total
                if not ok:o["malformed_block"]=1;break
            elif lab==0x01:
                if pos>=len(data):o["malformed_block"]=1;break
                n=data[pos]
                if pos+1+n>len(data):o["malformed_block"]=1;break
                pos+=1+n;pos,_,ok=subs(pos)
                if not ok:o["malformed_block"]=1;break
            else:
                o["unknown_block_count"]+=1;pos,_,ok=subs(pos)
                if not ok:o["malformed_block"]=1;break
        elif m==0x2C:
            if pos+10>len(data):o["malformed_block"]=1;break
            ip=data[pos+9];pos+=10
            if ip&128:pos+=3*(2**((ip&7)+1))
            if pos>=len(data):o["malformed_block"]=1;break
            pos+=1;pos,_,ok=subs(pos)
            if not ok:o["malformed_block"]=1;break
        else:o["unknown_block_count"]+=1;o["malformed_block"]=1;break
    return o
def extract_upload_features(path,original_name):
    path=Path(path);raw=path.read_bytes();low=raw.lower();p=parse_blocks(raw)
    w=h=n=mn=mx=avg=0;readable=0;ds=[]
    try:
        with Image.open(path) as im:
            if im.format=="GIF":
                readable=1;w,h=im.size;n=getattr(im,"n_frames",1)
                for fr in ImageSequence.Iterator(im):
                    d=fr.info.get("duration",0)
                    if d is not None:ds.append(float(d))
    except Exception:pass
    if ds:mn=min(ds);mx=max(ds);avg=float(np.mean(ds))
    off=p["trailer_offset"];tail=raw[off+1:] if off>=0 else b""
    return {"file_size":len(raw),"extension_is_gif":int(Path(original_name).suffix.lower()==".gif"),
      "valid_gif_signature":int(valid_signature(raw)),"header_version":raw[:6].decode("ascii",errors="replace") if raw[:6] in (b"GIF87a",b"GIF89a") else "INVALID",
      "pillow_readable":readable,"width":w,"height":h,"frame_count":n,"global_color_table_size":p["global_color_table_size"],
      "min_frame_delay_ms":mn,"max_frame_delay_ms":mx,"mean_frame_delay_ms":avg,"trailer_found":p["trailer_found"],
      "trailer_offset":off,"trailing_data_bytes":p["trailing_data_bytes"],"has_trailing_data":int(p["trailing_data_bytes"]>0),
      "unknown_block_count":p["unknown_block_count"],"malformed_block":p["malformed_block"],
      "comment_extension_bytes":p["comment_extension_bytes"],"application_extension_bytes":p["application_extension_bytes"],
      "size_to_dimension_ratio":len(raw)/max(w*h,1),"entropy":entropy(raw),"trailing_entropy":entropy(tail),
      "has_script_like_string":int(any(x in low for x in [b"<script",b"javascript:",b"<?php"])),
      "has_mz_signature":int(b"MZ" in raw),"sample_type":"uploaded"}
def rule_check(r):
    a=[]
    if r.get("valid_gif_signature",0)!=1:a.append("Invalid GIF signature")
    if r.get("trailer_found",0)!=1:a.append("GIF trailer not found")
    if r.get("trailing_data_bytes",0)>0:a.append(f"{int(r['trailing_data_bytes'])} bytes after GIF trailer")
    if r.get("malformed_block",0):a.append("Malformed/truncated block structure")
    if r.get("unknown_block_count",0):a.append("Unknown block marker")
    if r.get("has_mz_signature",0):a.append("MZ executable-header marker found")
    if r.get("has_script_like_string",0):a.append("Script-like string found")
    return a
def hybrid_decision(probability,reasons,threshold):
    if any("Invalid GIF" in x or "MZ executable" in x for x in reasons) or probability>=threshold:return "block"
    if probability>=max(.05,threshold*.5) or reasons:return "review"
    return "allow"
