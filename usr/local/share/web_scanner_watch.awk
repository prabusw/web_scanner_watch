BEGIN {
  # ---- tuning ----
  WINDOW    = 600      # seconds during which strikes add up
  MAXSCORE  = 3        # score that triggers a ban
  W_4XX     = 1        # any request answered with 4xx
  MAXCONN   = 5000     # forget connection state beyond this many entries
  NFTSET    = "inet filter tipidee_scanners"

  # exact addresses that must never be banned (loopback, private, Tailscale
  # and link-local ranges are already skipped in private_ip)
  ignore_ip[""] = 1
  # ignore_ip["203.0.113.7"] = 1

  svc = "?"
}

# ---------- helpers ----------
function epoch_now() { srand(); return srand() }

# s6-log adds the timestamp; stderr is unbuffered, flush anyway
function note(msg) {
  print msg > "/dev/stderr"
  fflush("/dev/stderr")
}

function valid_ip(ip,   o, i) {
  if (ip !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) return 0
  split(ip, o, ".")
  for (i = 1; i <= 4; i++) if (o[i] + 0 > 255) return 0
  return 1
}

function private_ip(ip,   o) {
  split(ip, o, ".")
  if (o[1] + 0 == 0 || o[1] + 0 == 10 || o[1] + 0 == 127) return 1
  if (o[1] + 0 == 192 && o[2] + 0 == 168) return 1
  if (o[1] + 0 == 172 && o[2] + 0 >= 16 && o[2] + 0 <= 31) return 1
  if (o[1] + 0 == 100 && o[2] + 0 >= 64 && o[2] + 0 <= 127) return 1
  if (o[1] + 0 == 169 && o[2] + 0 == 254) return 1
  if (o[1] + 0 >= 224) return 1
  return 0
}

function ban(ip, secs, why,   cmd, rc) {
  cmd = "nft add element " NFTSET " { " ip " timeout " secs "s }"
  rc = system(cmd)
  note("BAN " ip " for " secs "s - " why (rc ? " [nft failed, rc=" rc "]" : ""))
}

function strike(ip, w, why,   now, secs) {
  if (!valid_ip(ip) || private_ip(ip) || (ip in ignore_ip)) return
  now = epoch_now()
  if (ip in until && now < until[ip]) return
  if (!(ip in first) || now - first[ip] > WINDOW) { first[ip] = now; score[ip] = 0 }
  score[ip] += w
  if (score[ip] >= MAXSCORE) {
    bans[ip]++
    secs = (bans[ip] >= 3) ? 604800 : ((bans[ip] == 2) ? 86400 : 3600)
    ban(ip, secs, why)
    until[ip] = now + 60
    score[ip] = 0
    delete first[ip]
  } else {
    note("strike " ip " +" w " score=" score[ip] " " why)
  }
}

# ---------- per-connection state ----------
function remember(key, ip,   k) {
  if (!(key in conn)) {
    if (nconn >= MAXCONN) {
      for (k in conn) delete conn[k]
      for (k in pwhy) delete pwhy[k]
      nconn = 0
    }
    nconn++
  }
  conn[key] = ip
}

function forget(key) {
  if (key in conn) { delete conn[key]; nconn-- }
  delete pwhy[key]
}

# ---------- tipideed lines ----------
function on_tipideed(   pid, key, kind, path, code) {
  pid = $4; sub(/:$/, "", pid)
  key = svc ":" pid
  kind = $6

  if (kind == "start") {
    if ($7 == "ip" && valid_ip($8)) remember(key, $8)
    return
  }
  if (kind == "exit") { forget(key); return }

  if (kind == "request") {
    if (!(key in conn)) {
      if (!(svc in warned)) {
        warned[svc] = 1
        note("no client ip known for " svc " connections - add log start ip to tipidee.conf")
      }
      return
    }
    path = ""
    if (match($0, / path "[^"]*"/)) path = substr($0, RSTART + 7, RLENGTH - 8)
    pwhy[key] = substr(path, 1, 60)
    return
  }

  if (kind == "answer") {
    code = $7
    if (key in conn && code ~ /^4[0-9][0-9]$/) strike(conn[key], W_4XX, code " " pwhy[key])
    pwhy[key] = ""
    return
  }
}

# ---------- dispatch ----------

# tail prints a header whenever the output switches to another file
/^==> .* <==$/ {
  if (index($0, "httpsd-4")) svc = "h4"
  else if (index($0, "httpd-4")) svc = "p4"
  else svc = "?"
  next
}

# s6-log lines: "@<tai64n> program: ..."
$1 ~ /^@[0-9a-f]+$/ {
  if ($2 == "tipideed:" && $3 == "pid" && $5 == "info:") on_tipideed()
  next
}
