local node = os.getenv("NODE_NAME")
local cutoff = tonumber(os.getenv("COLLECT_FROM")) or 0
local function safe(s)
    s = tostring(s or "")
    local low = string.lower(s)
    local sensitive = {"authorization", "bearer ", "password", "passwd", "client-key-data",
                       "client-certificate-data", "private key", "access_token", "refresh_token",
                       "api_key", "api-key", "apikey", "secretaccesskey", "sk-proj-", "cookie:",
                       "sasl.jaas.config", "kubeadm join", "-----begin"}
    for _, token in ipairs(sensitive) do
        if string.find(low, token, 1, true) then return "[REDACTED sensitive log record]" end
    end
    s = string.gsub(s, "eyJ[%w_%-]+%.[%w_%-]+%.[%w_%-]+", "[REDACTED JWT]")
    s = string.gsub(s, "://[^%s/@]+:[^%s/@]+@", "://[REDACTED]@")
    s = string.gsub(s, "[%w_+/%-=]+", function(x) if #x >= 48 then return "[long-value]" else return x end end)
    return string.sub(s, 1, 3000)
end

function project(tag, t, r)
    if t.sec < cutoff then return -1, t, {} end
    local out = {node=node, sec=t.sec, nano=t.nsec, source=tag}
    if tag == "pods" then
        local path = r.source_path or ""
        local ns, pod, uid, container, file = path:match("/var/log/pods/([^/_]+)_([^/_]+)_([^/]+)/([^/]+)/([^/]+)$")
        if not uid then return -1, t, {} end
        out.namespace, out.pod, out.pod_uid, out.container = ns, pod, uid, container
        out.position = file .. ":" .. tostring(r.file_offset or "")
        out.message, out.stream = safe(r.log or r.message), r.stream or ""
    else
        out.message = safe(r.MESSAGE)
        out.priority = tostring(r.PRIORITY or "")
        out.position = (r._BOOT_ID or "") .. ":" .. tostring(r.__CURSOR or r._SOURCE_REALTIME_TIMESTAMP or "") .. ":" .. tostring(r._PID or "")
        out.container = "kubelet"
    end
    return 2, t, out
end
