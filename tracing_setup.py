import json
import os
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter
from openinference.instrumentation.langchain import LangChainInstrumentor

# Глобальный провайдер, инициализируется один раз
_tracer_provider = None
_per_trace_exporter = None  # экспортер для индивидуального лога трейса


class JSONLSpanExporter(SpanExporter):
    """Экспортирует спаны в файл JSONL. Путь можно менять на лету через set_file_path."""

    def __init__(self, file_path):
        self.file_path = file_path

    def set_file_path(self, file_path):
        self.file_path = file_path

    def export(self, spans):
        if not self.file_path:
            return
        with open(self.file_path, "a", encoding="utf-8") as f:
            for span in spans:
                span_dict = json.loads(span.to_json())
                f.write(json.dumps(span_dict, ensure_ascii=False) + "\n")

    def shutdown(self):
        pass


class MultiFileSpanExporter(SpanExporter):
    """
    Экспортирует спаны одновременно в:
      1. Единый файл (all_traces.jsonl) — агрегированный лог всех трейсов.
      2. Файл конкретного трейса (logs/trace_<N>.jsonl) — лог одного прогона.
    """

    def __init__(self, unified_path: str, logs_dir: str):
        self.unified_path = unified_path
        self.logs_dir = logs_dir
        os.makedirs(self.logs_dir, exist_ok=True)
        self._current_trace_file: str | None = None

    def set_trace_file(self, file_path: str):
        """Устанавливает путь к файлу текущего трейса."""
        self._current_trace_file = file_path

    def export(self, spans):
        for span in spans:
            span_dict = json.loads(span.to_json())
            line = json.dumps(span_dict, ensure_ascii=False) + "\n"

            # Пишем в единый файл
            with open(self.unified_path, "a", encoding="utf-8") as f:
                f.write(line)

            # Пишем в файл текущего трейса (если задан)
            if self._current_trace_file:
                with open(self._current_trace_file, "a", encoding="utf-8") as f:
                    f.write(line)

    def shutdown(self):
        pass


_multi_exporter: MultiFileSpanExporter | None = None


def setup_tracing(unified_path: str = "traces.jsonl", logs_dir: str = "logs"):
    """
    Инициализирует TracerProvider с MultiFileSpanExporter.
    Вызывать ОДИН РАЗ в начале программы.
    """
    global _tracer_provider, _multi_exporter

    os.makedirs(logs_dir, exist_ok=True)

    _multi_exporter = MultiFileSpanExporter(unified_path, logs_dir)
    _tracer_provider = TracerProvider()
    trace.set_tracer_provider(_tracer_provider)
    _tracer_provider.add_span_processor(SimpleSpanProcessor(_multi_exporter))

    LangChainInstrumentor().instrument(tracer_provider=_tracer_provider)
    print(f"[Трассировка] Единый лог: {unified_path} | Логи трейсов: {logs_dir}/")


def set_current_trace_file(file_path: str | None):
    """Переключает активный файл индивидуального трейса. None — отключить запись в файл трейса."""
    global _multi_exporter
    if _multi_exporter:
        _multi_exporter.set_trace_file(file_path)
