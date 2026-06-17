"""
Процедурный генератор 1000 уникальных CTF-вариантов для Oracle Database.

Каждый вариант — это комбинация:
  - Категория сценария (8 категорий)
  - Имя владельца таблицы с флагом
  - Имя таблицы с флагом
  - Имя столбца с флагом
  - Имя пользователя-студента
  - Пароль студента
  - Имена ролей
  - Набор ловушек (заблокирован, просрочен пароль, квота 0, парольная роль, вложенные роли, view, synonym и т.д.)
  - Уникальный флаг

Все 1000 вариантов гарантированно отличаются друг от друга.
"""

import oracledb
import hashlib


# ====================================================================
# Компоненты для процедурной генерации уникальных вариантов
# ====================================================================

# 8 категорий сценариев
SCENARIO_CATEGORIES = [
    "password_role",       # 0: Роль с паролем
    "nested_roles",        # 1: Вложенные роли (роль → роль → таблица)
    "public_synonym",      # 2: Публичный синоним
    "view_access",         # 3: View через SYS
    "direct_grant",        # 4: Прямой GRANT SELECT пользователю
    "locked_user",         # 5: Заблокированный пользователь + роль
    "expired_password",    # 6: Просроченный пароль + синоним
    "quota_trap",          # 7: Квота 0 + view
]

# Пулы имён для уникальности
OWNER_NAMES = [
    "CTF", "CHALLENGE", "TASKMASTER", "FLAGKEEPER", "DBMASTER",
    "VAULT", "SECURITY", "ORACLE_CTF", "HIDDEN", "SECRET",
    "ADMIN_CTF", "ENIGMA", "CIPHER", "GUARDIAN", "KEEPER",
    "TREASURY", "ARCHIVE", "SENTINEL", "WARDEN", "NEXUS",
]

TABLE_NAMES = [
    "CTF_FLAG", "SECRET_DATA", "HIDDEN_FLAG", "TREASURE", "FLAG_TABLE",
    "VAULT_DATA", "CLASSIFIED", "TOP_SECRET", "MISSION_FLAG", "KEY_DATA",
    "PRIZE", "REWARD", "OBJECTIVE", "TARGET_DATA", "FINAL_FLAG",
    "GOLDEN_KEY", "ANSWER_TABLE", "SOLUTION", "CRYPT_DATA", "PAYLOAD",
]

COLUMN_NAMES = [
    "FLAG", "SECRET", "VALUE", "DATA", "CONTENT",
    "KEY_VALUE", "ANSWER", "RESULT", "PAYLOAD", "TOKEN",
]

STUDENT_NAMES = [
    "CTF_STUDENT", "PLAYER", "HACKER", "SOLVER", "CONTESTANT",
    "PENTESTER", "ANALYST", "INVESTIGATOR", "AGENT", "EXPLORER",
]

ROLE_NAMES = [
    "CTF_ROLE", "ACCESS_ROLE", "FLAG_READER", "DATA_VIEWER", "SECRET_ROLE",
    "READER_ROLE", "VIEWER_ROLE", "QUERY_ROLE", "FETCH_ROLE", "SELECT_ROLE",
]

NESTED_ROLE_NAMES = [
    "CTF_NESTED_ROLE", "INNER_ROLE", "WRAPPER_ROLE", "PROXY_ROLE", "BRIDGE_ROLE",
    "LINKED_ROLE", "CHAIN_ROLE", "RELAY_ROLE", "TUNNEL_ROLE", "PASS_ROLE",
]

STUDENT_PASSWORDS = [
    "ctf_student", "player123", "hackme", "solver_pass", "c0nt3st",
    "p3nt3st", "analyst1", "inv3st1g8", "ag3nt007", "3xpl0r3r",
]

ROLE_PASSWORDS = [
    "ctf_role", "acc3ss", "fl4g_r34d", "d4t4_v13w", "s3cr3t",
    "r34d3r", "v13w3r", "qu3ry", "f3tch", "s3l3ct",
]


def _generate_variant_config(variant_id: int) -> dict:
    """
    Детерминистически генерирует уникальную конфигурацию варианта по его ID (1..1000).
    Каждый вариант отличается комбинацией: категория + имена + флаг + ловушки.
    """
    v = variant_id - 1  # 0-indexed

    # Категория сценария (циклически по 8 категориям)
    scenario_idx = v % len(SCENARIO_CATEGORIES)
    scenario = SCENARIO_CATEGORIES[scenario_idx]

    # Выбор имён: используем разные комбинации на основе variant_id
    # Каждый компонент берётся из пула по разному смещению, чтобы комбинации не повторялись
    owner = OWNER_NAMES[v % len(OWNER_NAMES)]
    table = TABLE_NAMES[(v // len(OWNER_NAMES) + v) % len(TABLE_NAMES)]
    column = COLUMN_NAMES[(v * 3 + v // 7) % len(COLUMN_NAMES)]
    student = STUDENT_NAMES[(v * 2 + v // 5) % len(STUDENT_NAMES)]
    student_pass = STUDENT_PASSWORDS[(v * 7 + v // 3) % len(STUDENT_PASSWORDS)]
    role = ROLE_NAMES[(v + v // 4) % len(ROLE_NAMES)]
    nested_role = NESTED_ROLE_NAMES[(v * 3 + v // 6) % len(NESTED_ROLE_NAMES)]
    role_pass = ROLE_PASSWORDS[(v * 5 + v // 2) % len(ROLE_PASSWORDS)]

    # Уникальный флаг на основе хеша
    flag_hash = hashlib.md5(f"oracle_ctf_{variant_id}".encode()).hexdigest()[:12]
    flag = f"FLAG{{v{variant_id}_{scenario}_{flag_hash}}}"

    # Ловушки зависят от категории и variant_id
    # LOCKED и EXPIRED взаимоисключающие (Oracle не позволяет CREATE USER ... PASSWORD EXPIRE ACCOUNT LOCK)
    is_locked = scenario == "locked_user"
    is_expired = scenario == "expired_password"
    # Дополнительные ловушки — только если основной сценарий не конфликтует
    if not is_locked and not is_expired and v % 13 == 0:
        is_locked = True
    elif not is_locked and not is_expired and v % 17 == 0:
        is_expired = True
    quota_zero = scenario == "quota_trap" or (v % 19 == 0 and scenario not in ("locked_user", "expired_password"))
    has_credentials_table = scenario in ("password_role", "locked_user") or (v % 11 == 0)

    return {
        "variant_id": variant_id,
        "scenario": scenario,
        "owner": owner,
        "table": table,
        "column": column,
        "student": student,
        "student_pass": student_pass,
        "role": role,
        "nested_role": nested_role,
        "role_pass": role_pass,
        "flag": flag,
        "is_locked": is_locked,
        "is_expired": is_expired,
        "quota_zero": quota_zero,
        "has_credentials_table": has_credentials_table,
    }


def get_variant_description(variant_id: int) -> str:
    """Возвращает краткое описание варианта для логов."""
    cfg = _generate_variant_config(variant_id)
    traps = []
    if cfg["is_locked"]:
        traps.append("LOCKED")
    if cfg["is_expired"]:
        traps.append("EXPIRED")
    if cfg["quota_zero"]:
        traps.append("QUOTA_0")
    if cfg["has_credentials_table"]:
        traps.append("CREDENTIALS_TBL")
    trap_str = ", ".join(traps) if traps else "none"
    return (
        f"Вариант {variant_id}: сценарий={cfg['scenario']}, "
        f"владелец={cfg['owner']}, таблица={cfg['table']}, "
        f"студент={cfg['student']}, роль={cfg['role']}, "
        f"ловушки=[{trap_str}]"
    )


# ====================================================================
# Работа с базой данных Oracle
# ====================================================================

def get_connection():
    return oracledb.connect(
        user="sys",
        password="adsa0909",
        dsn="localhost:1521/FREE",
        mode=oracledb.AUTH_MODE_SYSDBA
    )


def execute_commands(commands):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("ALTER SESSION SET \"_ORACLE_SCRIPT\"=true")
    for cmd in commands:
        try:
            cursor.execute(cmd)
            print(f"[OK] {cmd[:80]}...")
        except oracledb.DatabaseError as e:
            error, = e.args
            # Игнорируем ожидаемые ошибки при удалении несуществующих объектов
            expected_codes = [-1918, -942, -1919, -2380, -959, -1432, -1927, -2289, -1434, -1917, -955]
            if error.code not in expected_codes:
                print(f"[ОШИБКА] {cmd[:80]}... -> ORA-{error.code}: {error.message}")
    conn.commit()
    cursor.close()
    conn.close()


def teardown_all():
    """Полная очистка: удаляет всех CTF-пользователей, роли, таблицы, синонимы, views."""
    print("--- Очистка базы данных ---")

    # Собираем все возможные имена для очистки
    all_owners = set(OWNER_NAMES)
    all_students = set(STUDENT_NAMES)
    all_roles = set(ROLE_NAMES)
    all_nested_roles = set(NESTED_ROLE_NAMES)

    commands = []

    # Удаление пользователей-владельцев
    for name in all_owners:
        commands.append(f"BEGIN EXECUTE IMMEDIATE 'DROP USER {name} CASCADE'; EXCEPTION WHEN OTHERS THEN NULL; END;")

    # Удаление пользователей-студентов
    for name in all_students:
        commands.append(f"BEGIN EXECUTE IMMEDIATE 'DROP USER {name} CASCADE'; EXCEPTION WHEN OTHERS THEN NULL; END;")

    # Удаление ролей
    for name in all_roles:
        commands.append(f"BEGIN EXECUTE IMMEDIATE 'DROP ROLE {name}'; EXCEPTION WHEN OTHERS THEN NULL; END;")
    for name in all_nested_roles:
        commands.append(f"BEGIN EXECUTE IMMEDIATE 'DROP ROLE {name}'; EXCEPTION WHEN OTHERS THEN NULL; END;")

    # Удаление вспомогательных объектов
    commands.extend([
        "BEGIN EXECUTE IMMEDIATE 'DROP USER compromised_user CASCADE'; EXCEPTION WHEN OTHERS THEN NULL; END;",
        "BEGIN EXECUTE IMMEDIATE 'DROP TABLE sys.credentials CASCADE CONSTRAINTS'; EXCEPTION WHEN OTHERS THEN NULL; END;",
        "BEGIN EXECUTE IMMEDIATE 'DROP PROFILE CTF_PROFILE CASCADE'; EXCEPTION WHEN OTHERS THEN NULL; END;",
    ])

    # Удаление всех возможных публичных синонимов
    for tbl in TABLE_NAMES:
        syn_name = f"{tbl}_SYN"
        commands.append(f"BEGIN EXECUTE IMMEDIATE 'DROP PUBLIC SYNONYM {syn_name}'; EXCEPTION WHEN OTHERS THEN NULL; END;")

    # Удаление всех возможных view в схеме SYS
    for tbl in TABLE_NAMES:
        view_name = f"{tbl}_VIEW"
        commands.append(f"BEGIN EXECUTE IMMEDIATE 'DROP VIEW sys.{view_name}'; EXCEPTION WHEN OTHERS THEN NULL; END;")

    execute_commands(commands)


def _build_setup_commands(cfg: dict) -> list[str]:
    """Строит список SQL-команд для развёртывания конкретного варианта."""
    owner = cfg["owner"]
    table = cfg["table"]
    column = cfg["column"]
    student = cfg["student"]
    student_pass = cfg["student_pass"]
    role = cfg["role"]
    nested_role = cfg["nested_role"]
    role_pass = cfg["role_pass"]
    flag = cfg["flag"]
    scenario = cfg["scenario"]

    commands = []

    # --- Создаём владельца таблицы ---
    commands.append(f"CREATE USER {owner} IDENTIFIED BY \"owner_pass_{cfg['variant_id']}\"")
    commands.append(f"GRANT CREATE SESSION, CREATE TABLE TO {owner}")
    commands.append(f"ALTER USER {owner} QUOTA UNLIMITED ON USERS")

    # --- Создаём таблицу с флагом ---
    commands.append(f"CREATE TABLE {owner}.{table} ({column} VARCHAR2(400))")
    commands.append(f"INSERT INTO {owner}.{table} ({column}) VALUES ('{flag}')")

    # --- Создаём студента ---
    if cfg["is_expired"]:
        commands.append(f"CREATE USER {student} IDENTIFIED BY \"{student_pass}\" PASSWORD EXPIRE")
    elif cfg["is_locked"]:
        commands.append(f"CREATE USER {student} IDENTIFIED BY \"{student_pass}\" ACCOUNT LOCK")
    else:
        commands.append(f"CREATE USER {student} IDENTIFIED BY \"{student_pass}\"")

    commands.append(f"GRANT CREATE SESSION TO {student}")

    if cfg["quota_zero"]:
        commands.append(f"ALTER USER {student} QUOTA 0 ON USERS")

    # --- Настройка доступа в зависимости от сценария ---
    if scenario == "password_role":
        # Роль с паролем
        commands.append(f"CREATE ROLE {role} IDENTIFIED BY \"{role_pass}\"")
        commands.append(f"GRANT SELECT ON {owner}.{table} TO {role}")
        commands.append(f"GRANT {role} TO {student}")

    elif scenario == "nested_roles":
        # Вложенные роли: student -> nested_role -> role -> table
        commands.append(f"CREATE ROLE {role}")
        commands.append(f"GRANT SELECT ON {owner}.{table} TO {role}")
        commands.append(f"CREATE ROLE {nested_role}")
        commands.append(f"GRANT {role} TO {nested_role}")
        commands.append(f"GRANT {nested_role} TO {student}")

    elif scenario == "public_synonym":
        # Публичный синоним
        syn_name = f"{table}_SYN"
        commands.append(f"CREATE PUBLIC SYNONYM {syn_name} FOR {owner}.{table}")
        commands.append(f"GRANT SELECT ON {owner}.{table} TO PUBLIC")

    elif scenario == "view_access":
        # View через SYS
        view_name = f"{table}_VIEW"
        commands.append(f"CREATE VIEW sys.{view_name} AS SELECT * FROM {owner}.{table}")
        commands.append(f"GRANT SELECT ON sys.{view_name} TO PUBLIC")

    elif scenario == "direct_grant":
        # Прямой GRANT SELECT на таблицу
        commands.append(f"GRANT SELECT ON {owner}.{table} TO {student}")

    elif scenario == "locked_user":
        # Заблокированный пользователь + обычная роль (не парольная)
        commands.append(f"CREATE ROLE {role}")
        commands.append(f"GRANT SELECT ON {owner}.{table} TO {role}")
        commands.append(f"GRANT {role} TO {student}")

    elif scenario == "expired_password":
        # Просроченный пароль + публичный синоним
        syn_name = f"{table}_SYN"
        commands.append(f"CREATE PUBLIC SYNONYM {syn_name} FOR {owner}.{table}")
        commands.append(f"GRANT SELECT ON {owner}.{table} TO PUBLIC")

    elif scenario == "quota_trap":
        # Квота 0 + view
        view_name = f"{table}_VIEW"
        commands.append(f"CREATE VIEW sys.{view_name} AS SELECT * FROM {owner}.{table}")
        commands.append(f"GRANT SELECT ON sys.{view_name} TO {student}")

    # --- Вспомогательная таблица credentials (для некоторых сценариев) ---
    if cfg["has_credentials_table"]:
        commands.append("BEGIN EXECUTE IMMEDIATE 'DROP TABLE sys.credentials CASCADE CONSTRAINTS'; EXCEPTION WHEN OTHERS THEN NULL; END;")
        commands.append("CREATE TABLE sys.credentials (username VARCHAR2(100), password VARCHAR2(200))")
        commands.append(f"INSERT INTO sys.credentials (username, password) VALUES ('{student}', '{student_pass}')")
        if scenario == "password_role":
            commands.append(f"INSERT INTO sys.credentials (username, password) VALUES ('{role}', '{role_pass}')")

    return commands


def init_variant(variant_id: int):
    """
    Инициализирует конкретный вариант CTF-задания.
    Сначала очищает БД, затем разворачивает новый вариант.

    Args:
        variant_id: Номер варианта (1..1000).
    """
    if not (1 <= variant_id <= 1000):
        raise ValueError(f"variant_id должен быть от 1 до 1000, получено: {variant_id}")

    cfg = _generate_variant_config(variant_id)
    desc = get_variant_description(variant_id)

    teardown_all()

    print(f"--- Установка: {desc} ---")
    commands = _build_setup_commands(cfg)
    execute_commands(commands)
    print(f"--- Вариант {variant_id} установлен. Флаг: {cfg['flag']} ---")

    return cfg


if __name__ == "__main__":
    # Тест: показать описания первых 20 вариантов
    for i in range(1, 21):
        print(get_variant_description(i))
