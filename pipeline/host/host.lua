local node=os.getenv("NODE_NAME")
local function put(out,k,v)
    if type(v)=="string" or type(v)=="number" then
        local x=tostring(v):gsub("[%c]"," "):sub(1,512)
        if x~="" and x~="4294967295" and x~="unset" and x~="(none)" then out[k]=x end
    end
end
local function at(r,path)
    if r[path]~=nil then return r[path] end
    local v=r
    for part in path:gmatch("[^.]+") do
        if type(v)~="table" then return nil end
        v=v[part]
    end
    return v
end
local function terminal(v)
    return type(v)=="string" and v:gsub("^/dev/","") or nil
end
local function safecommand(raw)
    local exe,verb,unit=raw:match("^%s*([^%s]+)%s*([^%s]*)%s*([^%s]*)")
    if not exe or not exe:match("^[%w/._+-]+$") then return nil end
    local name=exe:match("([^/]+)$")
    local verbs={start=true,stop=true,restart=true,reload=true,status=true,enable=true,disable=true}
    if name=="systemctl" and verbs[verb] and unit:match("^[%w_.@-]+$") then return exe.." "..verb.." "..unit end
    if name=="service" and verb:match("^[%w_.@-]+$") and verbs[unit] then return exe.." "..verb.." "..unit end
    local function label(s) return #s<=100 and s:match("^[%w_.@-]+$") and not s:find("--",1,true) end
    if (name=="apt" or name=="apt-get") and (verb=="install" or verb=="remove" or verb=="purge" or verb=="show") and label(unit) then
        return exe.." "..verb.." "..unit
    end
    if name=="kubectl" and (verb=="get" or verb=="describe" or verb=="logs" or verb=="rollout") and label(unit) then
        return exe.." "..verb.." "..unit
    end
    if name=="journalctl" and verb=="-u" and label(unit) then return exe.." -u "..unit end
    return exe
end
function project(tag,t,r)
    local o={node=node,sec=t.sec,nano=t.nsec}
    if tag=="socketdiag" then
        if not r.sec or not r.nano then return -1,t,{} end
        o.sec=r.sec; o.nano=r.nano; o.category="socket"; o.action="socket_destroy"; o.dataset="linux.sock_diag"; o.quality="kernel_event"
        for _,key in ipairs({"source_ip","dest_ip","source_port","dest_port","uid","transport","sequence"}) do put(o,key,r[key]) end
    elseif tag=="hostauth" then
        local m=r.MESSAGE or ""
        local ident=r.SYSLOG_IDENTIFIER or ""
        o.dataset="journal.auth"
        put(o,"boot",r._BOOT_ID)
        put(o,"session",r._AUDIT_SESSION)
        put(o,"pid",r.SYSLOG_PID or r._PID)
        if ident=="sudo" then
            local user,tty,cwd,target,cmd=m:match("^%s*(%S+)%s*:%s*TTY=([^;]+)%s*;%s*PWD=([^;]+)%s*;%s*USER=([^;]+)%s*;%s*COMMAND=(.+)")
            if not user then return -1,t,{} end
            o.category="sudo"; o.action="sudo_command"; put(o,"user",user); put(o,"tty",terminal(tty:match("^%s*(.-)%s*$")))
            put(o,"cwd",cwd:match("^%s*(.-)%s*$")); put(o,"target_user",target:match("^%s*(.-)%s*$")); put(o,"command",safecommand(cmd))
        else
            o.category="auth"
            local method,user,ip=m:match("^Accepted (%S+) for (%S+) from (%S+)")
            if method then o.action="ssh_login" else
                method,user,ip=m:match("^Failed (%S+) for invalid user (%S+) from (%S+)")
                if not method then method,user,ip=m:match("^Failed (%S+) for (%S+) from (%S+)") end
                if method then o.action="ssh_failed" else
                    user=m:match("session opened for user ([%w_.@-]+)")
                    if user then o.action="session_open" else
                        user=m:match("session closed for user ([%w_.@-]+)")
                        if user then o.action="session_close" else
                            user,ip=m:match("^Disconnected from user (%S+) (%S+)")
                            if user then o.action="ssh_logout" else return -1,t,{} end
                        end
                    end
                end
            end
            put(o,"method",method); put(o,"user",user); put(o,"source_ip",ip)
        end
    else
        local stamp=r["@timestamp"]
        if type(stamp)=="string" and stamp:sub(-1)=="Z" and stamp:sub(1,19)<os.date("!%Y-%m-%dT%H:%M:%S",os.time()-8*86400) then return -1,t,{} end
        local ds=at(r,"event.dataset") or ""
        local act=at(r,"event.action") or ""
        local cat=at(r,"event.category")
        o.dataset=ds
        if type(cat)=="table" then cat=cat[1] end
        o.category=(ds:match("system%.([^%.]+)$") or (ds=="file" and "file") or cat or "audit")
        if ds:find("file_integrity",1,true) then o.category="file" end
        o.action=act~="" and act or "observed"
        local fields={beat_id="event.id",boot="host.boot.id",session="auditd.session",sequence="auditd.sequence",
           audit_type="auditd.message_type",user="user.name",login_user="user.audit.name",target_user="user.target.name",
           uid="user.id",pid="process.pid",process="process.name",executable="process.executable",cwd="process.working_directory",
           source_ip="source.ip",dest_ip="destination.ip",path="file.path",file_hash="file.hash.sha256",
           package="package.name",package_version="package.version",transport="network.transport"}
        for k,path in pairs(fields) do put(o,k,at(r,path)) end
        put(o,"tty",terminal(at(r,"system.audit.login.tty") or at(r,"auditd.data.tty") or at(r,"auditd.data.terminal")))
        if not o.source_ip then put(o,"source_ip",at(r,"system.audit.login.remote_address")) end
        -- Fluent Bit's JSON parser may consume a timestamp. The event's own clock takes precedence.
        put(o,"observed_at",r["@timestamp"])
    end
    return 2,t,o
end
