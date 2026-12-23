#!/usr/bin/sh
# One image, two processes (OPS-03). With no argument this is the web server, exactly as before. A scheduler
# Deployment passes `scheduler`: one Python process that runs the scheduled jobs and answers /health on port 5000; it
# never migrates (services/scheduler_process.py). Arguments after the role go to that process (`--health-port`).
# The access log is gunicorn's default line plus the request time in milliseconds (PERF-02-F1), so page times can
# be read from production logs.
case "${1:-web}" in
  web)
    exec gunicorn \
      --bind 0.0.0.0:5000 \
      --workers ${GUNICORN_WORKERS:-4} \
      --threads ${GUNICORN_THREADS:-4} \
      --worker-class gthread \
      --timeout 120 \
      --access-logfile - \
      --access-logformat '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s" %(M)sms' \
      --error-logfile - \
      app:app
    ;;
  scheduler)
    shift
    exec python -m services.scheduler_process "$@"
    ;;
  *)
    echo "entrypoint.sh: unknown role '$1' (web or scheduler)" >&2
    exit 64
    ;;
esac
