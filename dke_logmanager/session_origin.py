"""Read SSH origins from logind and Linux utmpx. Never guess by user alone."""
import ipaddress
from pathlib import Path
import struct

def logind(root,boot):
    rows={}
    for path in root.glob("*"):
        if not path.name.isalnum(): continue
        try:
            data=dict(x.split("=",1) for x in path.read_text().splitlines() if "=" in x)
            if data.get("SERVICE")!="sshd" or not data.get("REMOTE_HOST"): continue
            ip=str(ipaddress.ip_address(data["REMOTE_HOST"]))
            session=data["AUDIT"]
            if not session.isdigit() or session in ("0","4294967295"): continue
            ts=int(data["REALTIME"])/1000000
            row={"category":"auth","action":"session_origin","dataset":"systemd.logind","session":session,"boot":boot,
                 "source_ip":ip,"user":data["USER"],"pid":data.get("LEADER","")}
            if data.get("TTY"): row["tty"]=data["TTY"].removeprefix("/dev/")
            rows[session]=(ts,row)
        except (OSError,KeyError,ValueError): continue
    return rows

def history(db,root,now,emit):
    # glibc x86_64 struct utmp is 384 bytes on these Ubuntu hosts.
    for name in ("wtmp.1","wtmp"):
        p=root/name
        if not p.is_file(): continue
        with p.open("rb") as f:
            import os
            s=os.fstat(f.fileno()); ident=str(s.st_dev)+":"+str(s.st_ino)
            prev=db.execute("SELECT pos FROM wtmp_cursor WHERE file=?",(ident,)).fetchone()
            pos=prev[0] if prev and prev[0]<=s.st_size else 0
            f.seek(pos)
            while True:
                raw=f.read(384)
                if len(raw)!=384: break
                pos+=384
                typ=struct.unpack_from("<h",raw,0)[0]
                if typ not in (7,8): continue
                ts=struct.unpack_from("<i",raw,340)[0]+struct.unpack_from("<i",raw,344)[0]/1e6
                if not now-8*86400<ts<=now+5: continue
                def field(a,b):return raw[a:b].split(b"\0",1)[0].decode(errors="replace")
                tty=field(8,40).removeprefix("/dev/")
                if not tty.startswith("pts/"):continue
                pid=str(struct.unpack_from("<i",raw,4)[0]); row={"category":"auth","dataset":"linux.wtmp","tty":tty,"pid":pid}
                if typ==7:
                    try: ip=str(ipaddress.ip_address(field(76,332)))
                    except ValueError:continue
                    row.update(action="wtmp_login",source_ip=ip,user=field(44,76))
                else: row["action"]="wtmp_logout"
                emit("wtmp|"+ident+"|"+str(pos),ts,row)
            db.execute("INSERT OR REPLACE INTO wtmp_cursor VALUES(?,?)",(ident,pos))
