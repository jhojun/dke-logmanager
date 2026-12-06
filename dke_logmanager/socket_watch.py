"""Receive Linux INET socket-destruction notifications. No packet payloads or listening sockets."""
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import socket
import struct
import time

def unpack(data,group):
    offset=0
    while offset+16<=len(data):
        size,kind=struct.unpack_from("=IH",data,offset)
        if size<16 or offset+size>len(data): break
        row=data[offset+16:offset+size]; offset+=(size+3)&~3
        if kind!=20 or len(row)<72: continue
        family=row[0]
        if family not in (socket.AF_INET,socket.AF_INET6): continue
        width=4 if family==socket.AF_INET else 16
        local=ipaddress.ip_address(row[8:8+width]); remote=ipaddress.ip_address(row[24:24+width])
        if local.is_loopback or remote.is_loopback: continue
        sp,dp=struct.unpack_from("!HH",row,4); uid,inode=struct.unpack_from("=II",row,64)
        proto="udp" if group & 10 else "tcp" if group & 5 else "inet"
        yield {"source_ip":str(local),"dest_ip":str(remote),"source_port":str(sp),"dest_port":str(dp),"uid":str(uid),
               "transport":proto+("6" if width==16 else ""),"sequence":str(inode)}
def main():
    os.umask(0o077)
    root=Path("/state/socket-events"); root.mkdir(mode=0o700,exist_ok=True)
    out=logging.getLogger("socket-events");out.setLevel(logging.INFO)
    out.addHandler(RotatingFileHandler(root/"current.jsonl",maxBytes=8*1024*1024,backupCount=4))
    with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,4) as s:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1024*1024)
        s.bind((0,15)); Path("/tmp/socket-ready").touch()
        while True:
            try: payload,peer=s.recvfrom(1024*1024)
            except OSError as err:
                if err.errno==105:
                    print("Kernel socket notification buffer overflow",flush=True); continue
                raise
            for doc in unpack(payload,peer[1]):
                t=time.time_ns()
                doc.update(sec=t//1000000000,nano=t%1000000000,category="socket",action="socket_destroy",dataset="linux.sock_diag",quality="kernel_event")
                out.info(json.dumps(doc,separators=(",",":")))
if __name__=="__main__": main()
