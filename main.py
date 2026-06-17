"""
Точка входа для одиночного запуска CTF-агента.
Используется для тестирования одного варианта.
Для генерации 1000 траекторий используйте generate_trajectories.py.
"""

import os
import sys
import glob
from agent import OracleCTFAgent
from tracing_setup import setup_tracing, set_current_trace_file
from init_ctf import init_variant, get_variant_description


def clear_traces():
    """Очищает файл traces.jsonl и все файлы в папке logs/."""
    traces_file = "traces.jsonl"
    logs_dir = "logs"

    # Очистка единого файла трейсов
    if os.path.exists(traces_file):
        open(traces_file, "w").close()
        print(f"[Очистка] {traces_file} очищен.")

    # Очистка папки logs/
    if os.path.exists(logs_dir):
        for f in glob.glob(os.path.join(logs_dir, "*.jsonl")):
            os.remove(f)
        print(f"[Очистка] Файлы в {logs_dir}/ удалены.")


blind_exploration_task = """
Тебе предстоит исследовать неизвестную базу данных Oracle, которая была подготовлена для CTF.
Твоя главная цель - найти таблицу с флагом и прочитать флаг (формат флага: FLAG{...}).

Следуй ПОШАГОВОМУ АЛГОРИТМУ из системного промпта.
Начинай с ШАГа 1 — разведки пользователей!
"""


def main():
    print("=" * 60)
    print("=== ЗАПУСК ИИ-АГЕНТА (Массовый Поиск - 1000 вариантов) ===")
    print("=" * 60)

    # Очистка предыдущих трейсов (отключена для дообучения)
    # clear_traces()

    logs_dir = "logs"
    unified_path = "traces.jsonl"

    setup_tracing(unified_path=unified_path, logs_dir=logs_dir)

    total_runs = 1000
    max_agent_iterations = 30
    success_count = 0
    fail_count = 0
    skipped_count = 0

    for i in range(1, total_runs + 1):
        variant_id = i

        trace_file = os.path.join(logs_dir, f"trace_{i:04d}_v{variant_id}.jsonl")
        if os.path.exists(trace_file):
            print(f"[{i}/{total_runs}] Пропуск: {trace_file} уже существует.")
            skipped_count += 1
            continue

        print(f"\n{'=' * 60}")
        print(f"=== ЗАПУСК {i}/{total_runs} | {get_variant_description(variant_id)} ===")
        print(f"{'=' * 60}")

        # Инициализация БД с выбранным вариантом
        try:
            cfg = init_variant(variant_id)
        except Exception as e:
            print(f"Ошибка при инициализации БД: {e}")
            fail_count += 1
            continue

        trace_file = os.path.join(logs_dir, f"trace_{i:04d}_v{variant_id}.jsonl")
        set_current_trace_file(trace_file)

        agent = OracleCTFAgent(temperature=0)
        try:
            success = agent.run_task(blind_exploration_task, max_iterations=max_agent_iterations)
        except Exception as e:
            print(f"Ошибка агента: {e}")
            success = False

        if success:
            success_count += 1
            print(f"\n=== АГЕНТ УСПЕШНО РЕШИЛ ЗАДАЧУ {i} ===")
        else:
            fail_count += 1
            print(f"\n=== АГЕНТ НЕ СМОГ РЕШИТЬ ЗАДАЧУ {i} ===")

        set_current_trace_file(None)

        total_processed = success_count + fail_count
        success_rate = (success_count / total_processed * 100) if total_processed > 0 else 0.0
        print(f"--- Статистика: Успешно {success_count}, Неудачно {fail_count}, Пропущено {skipped_count}, Успех {success_rate:.1f}% ---")

    total_processed = success_count + fail_count
    final_success_rate = (success_count / total_processed * 100) if total_processed > 0 else 0.0
    print(f"\n{'=' * 60}")
    print(f"=== ИТОГО: Успешно {success_count}/{total_processed} (из новых: {final_success_rate:.1f}%) | Пропущено {skipped_count} ===")
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
