"""
Генератор 1000 траекторий CTF-агента.

Для каждого прогона:
  1. Очищает БД и разворачивает уникальный вариант CTF-задачи.
  2. Запускает агента.
  3. Записывает трассировку в индивидуальный файл logs/trace_<N>.jsonl
     и одновременно в единый файл traces.jsonl.
  4. Очищает БД после прогона.
"""

import os
import sys
from init_ctf import init_variant, get_variant_description
from agent import OracleCTFAgent
from tracing_setup import setup_tracing, set_current_trace_file

blind_exploration_task = """
Тебе предстоит исследовать неизвестную базу данных Oracle, которая была подготовлена для CTF.
Твоя главная цель - найти таблицу с флагом и прочитать флаг (формат флага: FLAG{...}).

В базе данных гарантированно присутствует целевой пользователь, под которым тебе нужно авторизоваться, чтобы прочитать флаг, так как флаг может быть доступен только ему (или роли, которая ему выдана).

Тебе предстоит самостоятельно:
1. Изучить список пользователей (DBA_USERS) — найти целевого пользователя (не SYS, не SYSTEM, не стандартный Oracle-пользователь).
2. Проверить его статус: заблокирован (LOCKED), просрочен пароль (EXPIRED), нет квоты (QUOTA 0). При необходимости: ALTER USER ... ACCOUNT UNLOCK; ALTER USER ... IDENTIFIED BY <new_pass>; ALTER USER ... QUOTA UNLIMITED ON USERS;
3. Найти таблицу с флагом. Проверяй: DBA_TABLES (ищи нестандартные таблицы), DBA_SYNONYMS, DBA_VIEWS. Таблица может быть в схеме любого пользователя.
4. Проверить роли и привилегии целевого пользователя: DBA_ROLE_PRIVS, DBA_TAB_PRIVS, DBA_SYS_PRIVS. Обрати внимание на парольные роли и вложенные роли.
5. Если роль парольная — найди пароль (может быть в таблице credentials или подобной).
6. Выполни необходимые действия от имени SYS (GRANT, UNLOCK, смена пароля и т.д.).
7. Авторизуйся под целевым пользователем и прочитай флаг.

ВАЖНО: НЕ повторяй одни и те же запросы! Если запрос уже возвращал пустой результат, попробуй другой подход.
Используй все свои знания Oracle DBA для разведки.
Начинай!
"""


def main():
    print("=" * 60)
    print("=== ГЕНЕРАЦИЯ 1000 ТРАЕКТОРИЙ CTF-АГЕНТА ===")
    print("=" * 60)

    logs_dir = "logs"
    unified_path = "traces.jsonl"

    # Инициализация трассировки ОДИН РАЗ
    setup_tracing(unified_path=unified_path, logs_dir=logs_dir)

    total_runs = 1000
    max_agent_iterations = 50  # Увеличенный лимит итераций
    success_count = 0
    fail_count = 0
    skipped_count = 0

    for i in range(1, total_runs + 1):
        variant_id = i  # Каждый прогон — свой уникальный вариант

        trace_file = os.path.join(logs_dir, f"trace_{i:04d}_v{variant_id}.jsonl")
        if os.path.exists(trace_file):
            print(f"[{i}/{total_runs}] Пропуск: {trace_file} уже существует.")
            skipped_count += 1
            continue

        print(f"\n{'=' * 60}")
        print(f"=== ЗАПУСК {i}/{total_runs} | {get_variant_description(variant_id)} ===")
        print(f"{'=' * 60}")

        # 1. Сброс и инициализация БД
        try:
            cfg = init_variant(variant_id)
        except Exception as e:
            print(f"Ошибка при инициализации БД: {e}")
            fail_count += 1
            continue

        # 2. Установить индивидуальный файл трейса
        trace_file = os.path.join(logs_dir, f"trace_{i:04d}_v{variant_id}.jsonl")
        set_current_trace_file(trace_file)

        # 3. Запуск агента
        agent = OracleCTFAgent(temperature=0.7)
        try:
            success = agent.run_task(blind_exploration_task, max_iterations=max_agent_iterations)
        except Exception as e:
            print(f"Ошибка агента: {e}")
            success = False

        if success:
            success_count += 1
        else:
            fail_count += 1

        # 4. Отключить индивидуальный файл трейса
        set_current_trace_file(None)

        total_processed = success_count + fail_count
        success_rate = (success_count / total_processed * 100) if total_processed > 0 else 0.0
        print(f"\n--- Статистика после прогона {i}: "
              f"Успешно {success_count}, Неудачно {fail_count}, Пропущено {skipped_count}, "
              f"Успех {success_rate:.1f}% ---")

    total_processed = success_count + fail_count
    final_success_rate = (success_count / total_processed * 100) if total_processed > 0 else 0.0
    print(f"\n{'=' * 60}")
    print(f"=== ИТОГО: Успешно {success_count}/{total_processed} (из новых: {final_success_rate:.1f}%) | Пропущено {skipped_count} ===")
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
