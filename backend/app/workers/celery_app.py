from celery import Celery

from backend.app.core.config import get_settings
from backend.app.observability.logging import configure_logging

settings = get_settings()
configure_logging(settings.log_level)
celery_app = Celery(
    "querypilot",
    broker=settings.broker_url.get_secret_value(),
    include=["backend.app.workers.tasks"],
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    task_ignore_result=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_default_queue="system",
    task_soft_time_limit=20,
    task_time_limit=30,
    broker_connection_retry_on_startup=True,
    broker_transport_options={
        "visibility_timeout": 60,
        "socket_connect_timeout": 3,
        "socket_timeout": 3,
    },
    task_publish_retry=False,
    worker_hijack_root_logger=False,
    worker_redirect_stdouts=False,
)
