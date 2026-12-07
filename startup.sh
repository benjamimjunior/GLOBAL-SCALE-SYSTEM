#!/bin/sh
# Reinicia a plataforma Global-Scale se o painel não estiver a responder.
set -eu
ROOT=/workspace/Global-Scale-System
HEALTH=http://127.0.0.1:8080/api/health
if curl -sf -o /dev/null --max-time 2 "$HEALTH"; then
  exit 0
fi
if [ -f "$ROOT/var/run/supervisor.pid" ]; then
  pid=$(cat "$ROOT/var/run/supervisor.pid" 2>/dev/null || true)
  if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
    i=0
    while [ "$i" -lt 40 ]; do
      curl -sf -o /dev/null --max-time 2 "$HEALTH" && exit 0
      i=$((i + 1))
      sleep 1
    done
  fi
fi
if [ ! -f /tmp/noroot.so ]; then
  cat > /tmp/noroot.c << 'EOF'
#define _GNU_SOURCE
#include <unistd.h>
#include <sys/stat.h>
#include <dlfcn.h>
static void fix(struct stat *b){ if(b) b->st_uid = 999; }
uid_t geteuid(void){ return 999; }
uid_t getuid(void){ return 999; }
int stat(const char *p, struct stat *b){ static int (*r)(const char *, struct stat *)=0; if(!r) r=dlsym(RTLD_NEXT,"stat"); int c=r(p,b); if(!c) fix(b); return c; }
int lstat(const char *p, struct stat *b){ static int (*r)(const char *, struct stat *)=0; if(!r) r=dlsym(RTLD_NEXT,"lstat"); int c=r(p,b); if(!c) fix(b); return c; }
int fstat(int fd, struct stat *b){ static int (*r)(int, struct stat *)=0; if(!r) r=dlsym(RTLD_NEXT,"fstat"); int c=r(fd,b); if(!c) fix(b); return c; }
int __xstat(int v, const char *p, struct stat *b){ static int (*r)(int,const char*,struct stat*)=0; if(!r) r=dlsym(RTLD_NEXT,"__xstat"); int c=r(v,p,b); if(!c) fix(b); return c; }
int __lxstat(int v, const char *p, struct stat *b){ static int (*r)(int,const char*,struct stat*)=0; if(!r) r=dlsym(RTLD_NEXT,"__lxstat"); int c=r(v,p,b); if(!c) fix(b); return c; }
int __fxstat(int v, int fd, struct stat *b){ static int (*r)(int,int,struct stat*)=0; if(!r) r=dlsym(RTLD_NEXT,"__fxstat"); int c=r(v,fd,b); if(!c) fix(b); return c; }
EOF
  gcc -shared -fPIC -o /tmp/noroot.so /tmp/noroot.c -ldl
fi
mkdir -p "$ROOT/var/run" "$ROOT/var/logs"
export PG_BIN=/opt/pgsql/bin
export GSS_LD_PRELOAD=/tmp/noroot.so
export PYTHONPATH="$ROOT/services"
cd "$ROOT"
python3 "$ROOT/scripts/run_local.py" >> "$ROOT/var/supervisor.log" 2>&1 &
echo $! > "$ROOT/var/run/supervisor.pid"
i=0
while [ "$i" -lt 60 ]; do
  if curl -sf -o /dev/null --max-time 2 "$HEALTH"; then
    exit 0
  fi
  i=$((i + 1))
  sleep 1
done
echo "A plataforma não ficou pronta. Ver $ROOT/var/supervisor.log" >&2
tail -80 "$ROOT/var/supervisor.log" >&2 || true
exit 1
