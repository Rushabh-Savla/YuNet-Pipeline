"""One GPU pipeline per process; threaded streaming without CUDA pre-fork."""
bind = "0.0.0.0:5000"
workers = 1
worker_class = "gthread"
threads = 16
preload_app = False
timeout = 60
graceful_timeout = 15
accesslog = "-"
# Do not log URL query strings, headers, or credentials.
access_log_format = '%(h)s %(m)s %(U)s %(s)s %(D)s'


def post_worker_init(worker):
    from main_rtsp import start_pipeline
    worker.pipeline = start_pipeline()


def worker_exit(server, worker):
    if hasattr(worker, "pipeline"):
        from main_rtsp import stop_pipeline
        stop_pipeline(worker.pipeline)
