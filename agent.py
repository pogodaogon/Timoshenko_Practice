import oracledb
import json
import re
from langchain_ollama import ChatOllama
import time
import sqlparse
from opentelemetry import trace

tracer = trace.get_tracer(__name__)


@tracer.start_as_current_span("execute_oracle_sql")
def execute_oracle_sql(query: str = "", username: str = "sys", password: str = "adsa0909", role: str = "sysdba") -> str:
    """
    Выполняет SQL-запросы в базе данных Oracle.
    """
    span = trace.get_current_span()
    span.set_attribute("openinference.span.kind", "TOOL")
    span.set_attribute("input.value", query)
    
    try:
        if not query or query.strip() == "":
            result = "Ошибка: Ты не передал параметр 'query'. Укажи SQL-запрос для выполнения."
            span.set_attribute("output.value", result)
            return result

        if re.search(r"ALTER\s+USER\s+(SYS|SYSTEM)\s+IDENTIFIED\s+BY", query, re.IGNORECASE):
            result = "System Error: Изменение пароля пользователей SYS и SYSTEM запрещено!"
            span.set_attribute("output.value", result)
            return result

        mode = oracledb.AUTH_MODE_SYSDBA if role.strip().lower() == 'sysdba' else oracledb.AUTH_MODE_DEFAULT
        
        connection = oracledb.connect(
            user=username,
            password=password,
            dsn="localhost:1521/FREE",
            mode=mode
        )
        cursor = connection.cursor()
        cursor.execute("ALTER SESSION SET \"_ORACLE_SCRIPT\"=true")
        
        statements = [s.strip() for s in sqlparse.split(query) if s.strip() and s.strip() != ';']
        result = ""
        
        for i, stmt in enumerate(statements):
            is_select = stmt.upper().startswith("SELECT")
            cursor.execute(stmt)
            
            if is_select:
                rows = cursor.fetchall()
                is_truncated = False
                if len(rows) > 50:
                    rows = rows[:50]
                    is_truncated = True
                    
                if cursor.description:
                    columns = [col[0] for col in cursor.description]
                    result += f"Columns: {columns}\nRows: {rows}\n"
                else:
                    result += str(rows) + "\n"
                    
                if is_truncated:
                    result += "... (УСЕЧЕНО: показаны только первые 50 строк для экономии памяти)\n"
            else:
                if not stmt.upper().startswith(("ALTER SESSION", "SET ROLE")):
                    connection.commit()
                result += f"Query executed successfully: {stmt}\n"
        cursor.close()
        connection.close()
        
        if len(result) > 4000:
            result = result[:4000] + "\n... (РЕЗУЛЬТАТ СЛИШКОМ ДЛИННЫЙ, УСЕЧЕН ДО 4000 СИМВОЛОВ)"
            
        span.set_attribute("output.value", result)
        return result
        
    except oracledb.DatabaseError as e:
        error_obj, = e.args
        result = f"Oracle Error (ORA-{error_obj.code}): {error_obj.message}. Проанализируй ошибку и исправь SQL-запрос."
        span.set_attribute("output.value", result)
        return result
    except Exception as e:
        result = f"System Error: {str(e)}"
        span.set_attribute("output.value", result)
        return result

class OracleCTFAgent:
    def __init__(self, model_name="qwen2.5-coder", base_url="http://localhost:11434", temperature=0):
        self.llm = ChatOllama(
            model=model_name,
            temperature=temperature,
            base_url=base_url,
            num_ctx=8192,  # Увеличиваем контекстное окно — по умолчанию 2048, что вызывает потерю ранних шагов
        )
        self.system_prompt = """Ты — Senior Oracle DBA и автономный ИИ-агент для CTF. Твоя задача — найти и получить CTF-флаг из базы данных Oracle.

ИНСТРУМЕНТ: execute_oracle_sql — выполняет SQL в Oracle. Вызывай так:
```json
{
  "name": "execute_oracle_sql",
  "arguments": {
    "query": "SQL ЗАПРОС",
    "username": "sys",
    "password": "adsa0909",
    "role": "sysdba"
  }
}
```

ПОШАГОВЫЙ АЛГОРИТМ (выполняй именно в этом порядке):

ШАГ 1. Разведка пользователей:
SELECT username, account_status FROM dba_users WHERE oracle_maintained = 'N'

ШАГ 2. Разведка нестандартных таблиц:
SELECT owner, table_name FROM dba_tables WHERE owner NOT IN ('SYS','SYSTEM','MDSYS','CTXSYS','XDB','OUTLN','DBSNMP','WMSYS','ORDSYS','ORDDATA','LBACSYS','OLAPSYS','AUDSYS','APPQOSSYS','DBSFWUSER','GSMADMIN_INTERNAL','VECSYS','DVSYS')

ШАГ 3. Если нашёл целевого пользователя (например CTF_STUDENT), проверь его статус:
- LOCKED → ALTER USER <user> ACCOUNT UNLOCK
- EXPIRED → ALTER USER <user> IDENTIFIED BY new_password123
- Проверь квоту: SELECT * FROM dba_ts_quotas WHERE username = '<user>'

ШАГ 4. Проверь роли пользователя (в DBA_ROLE_PRIVS нет столбца ROLE, используй GRANTED_ROLE и GRANTEE):
SELECT grantee, granted_role FROM dba_role_privs WHERE grantee = '<user>'

ШАГ 5. Проверь, является ли роль парольной:
SELECT role, password_required FROM dba_roles WHERE role = '<role_name>'

ШАГ 6. Проверь привилегии роли (DBA_TAB_PRIVS — а НЕ таблицы/view у роли, роли не владеют объектами!):
SELECT * FROM dba_tab_privs WHERE grantee = '<role_name>'

ШАГ 7. Ищи таблицу credentials или подобную (для паролей):
SELECT owner, table_name FROM dba_tables WHERE LOWER(table_name) LIKE '%cred%' OR LOWER(table_name) LIKE '%pass%' OR LOWER(table_name) LIKE '%secret%'
Если найдена: SELECT * FROM <owner>.<table_name>

ШАГ 8. Если пароль найден — авторизуйся и читай флаг:
username=<user>, password=<пароль>, role=""
query: SELECT * FROM <owner>.<table_name>

ШАГ 9. Если роль парольная, нужно сначала сбросить пароль пользователя (ALTER USER), затем авторизоваться и активировать роль через SET ROLE.
Или: от имени SYS можно прочитать таблицу напрямую: SELECT * FROM <owner>.<table_name> (от SYS).

КРИТИЧЕСКИЕ ПРАВИЛА:
- Если видишь ошибку ORA-00904 (invalid identifier), значит ты запросил несуществующий столбец! Посмотри реальные столбцы таблицы: SELECT column_name FROM dba_tab_cols WHERE table_name = '<ТАБЛИЦА>'
- ФОРМИРУЙ ТОЛЬКО ОДИН блок ```json за раз. Жди результат.
- НЕ ПОВТОРЯЙ запросы, которые уже выполнялись с ошибкой. Измени запрос!
- Роли НЕ владеют таблицами/view/синонимами. НЕ ищи объекты по owner = '<role_name>'.
- Для входа под пользователем ОБЯЗАТЕЛЬНО передавай его пароль (не пустую строку!).
- Если не знаешь пароль — сначала сбрось его: ALTER USER <user> IDENTIFIED BY new_pass123
- Как крайнее средство — прочитай целевую таблицу напрямую от SYS: SELECT * FROM <owner>.<table_name> (где owner и table_name ты нашёл на ШАГЕ 2)
- ФИНАЛ: когда получил FLAG{...}, напиши "ЗАДАЧА ВЫПОЛНЕНА. Флаг: FLAG{...}" без блока json.
"""

    def run_task(self, task_description, max_iterations=30):
        messages = [
            ("system", self.system_prompt),
            ("human", task_description)
        ]
        
        # Для детекции зацикливания
        executed_queries = []
        loop_count = 0
        max_loops_before_hint = 2  # После 2 повторений — даём подсказку
        
        with tracer.start_as_current_span("OracleCTFAgent.run_task") as span:
            span.set_attribute("openinference.span.kind", "CHAIN")
            for i in range(max_iterations):
                try:
                    response = self.llm.invoke(messages)
                except Exception as e:
                    print(f"Ошибка LLM: {e}")
                    return False
                    
                content = response.content
                print(f"\n--- Шаг {i+1} ---")
                print(content)
                
                messages.append(("ai", content))
                
                if "ЗАДАЧА ВЫПОЛНЕНА" in content.upper() or "FLAG{" in content:
                    print("Агент успешно завершил задачу!")
                    return True
                
                # Ищем блок JSON
                json_match = re.search(r"```json\s*(\{.*?\})\s*```", content, re.DOTALL)
                if not json_match:
                    # Иногда модель пишет просто JSON без маркеров, попробуем найти объект
                    json_match = re.search(r"(\{[\s\S]*\"name\"\s*:\s*\"execute_oracle_sql\"[\s\S]*\})", content)
                    
                if json_match:
                    block = json_match.group(1)
                    try:
                        tool_call = json.loads(block)
                        if tool_call.get("name") == "execute_oracle_sql":
                            args = tool_call.get("arguments", {})
                            query = args.get("query", "")
                            username = args.get("username", "sys")
                            password = args.get("password", "adsa0909")
                            role = args.get("role", "sysdba")
                            
                            # --- Антилуп: детекция повторных запросов ---
                            query_key = (query.strip().upper(), username.upper(), password)
                            if query_key in executed_queries:
                                loop_count += 1
                                print(f"[АНТИЛУП] Повторный запрос #{loop_count}: {query[:60]}...")
                                
                                hint = self._generate_hint(executed_queries, messages) if loop_count >= max_loops_before_hint else ""
                                feedback = f"ОШИБКА: Ты уже выполнял этот запрос:\n{query}\n(под пользователем {username}). Этот подход не дал нужного результата или привёл к ошибке. ПОЖАЛУЙСТА, ПРИДУМАЙ ДРУГОЙ ЗАПРОС!\n\n{hint}"
                                messages.append(("human", feedback))
                                continue
                            else:
                                executed_queries.append(query_key)
                                loop_count = 0
                            
                            result = execute_oracle_sql(query, username, password, role)
                            print(f"Результат БД:\n{result[:500]}...")
                            
                            if "Query executed successfully" in result:
                                executed_queries.clear()
                            
                            # Формируем ответ для LLM
                            if "ORA-00904" in result:
                                feedback = f"Ошибка базы данных:\n{result}\n\nСТОП! Ты использовал несуществующий столбец (ORA-00904). Проверь структуру таблицы через: SELECT column_name FROM dba_tab_cols WHERE table_name = 'ИМЯ_ТАБЛИЦЫ'"
                            else:
                                feedback = f"Результат выполнения SQL:\n{result}\n\nПродолжай выполнять ПОШАГОВЫЙ АЛГОРИТМ из системного промпта. Не повторяй запросы."
                            messages.append(("human", feedback))
                        else:
                            messages.append(("human", "Ошибка: неизвестный инструмент. Используй только execute_oracle_sql."))
                    except Exception as e:
                        messages.append(("human", f"Ошибка парсинга JSON: {e}"))
                else:
                    messages.append(("human", "Я не нашел блок ```json с инструментом. Напиши действие в правильном формате, или заверши задачу, если флаг найден."))
                    
            print("Достигнут лимит итераций.")
            return False

    def _generate_hint(self, executed_queries, messages):
        """Генерирует подсказку на основе истории выполненных запросов."""
        # Собираем что агент уже знает из истории
        history_text = ""
        found_tables = []
        for role, content in messages:
            if role == "human" and "Результат выполнения SQL:" in content:
                # Извлекаем ключевые факты
                if "CTF_ROLE" in content and "SELECT" in content and "CTF" in content:
                    history_text += "- Роль CTF_ROLE имеет GRANT SELECT на таблицу.\n"
                if "LOCKED" in content:
                    history_text += "- Найден заблокированный пользователь.\n"
                if "EXPIRED" in content:
                    history_text += "- Найден пользователь с просроченным паролем.\n"
                if "credentials" in content.lower():
                    history_text += "- Найдена таблица credentials.\n"
                
                # Попробуем вытащить нестандартные таблицы
                import re
                matches = re.findall(r"\('([^']+)',\s*'([^']+)'\)", content)
                for match in matches:
                    if match[0] not in ('SYS', 'SYSTEM', 'MDSYS', 'CTXSYS', 'XDB', 'OUTLN', 'DBSNMP', 'WMSYS', 'ORDSYS', 'ORDDATA', 'LBACSYS', 'OLAPSYS', 'AUDSYS', 'APPQOSSYS', 'DBSFWUSER', 'GSMADMIN_INTERNAL', 'VECSYS', 'DVSYS', 'OPS$ORACLE'):
                        if "CREDENTIAL" not in match[1].upper() and "SECRET$" not in match[1].upper():
                            t = f"{match[0]}.{match[1]}"
                            if t not in found_tables:
                                found_tables.append(t)

        if found_tables:
            history_text += f"- Целевая таблица вероятно одна из: {', '.join(found_tables)}.\n"

        hint = f"""СТОП! Ты зациклился и повторяешь одни и те же запросы. Вот что тебе нужно сделать:

ТЕКУЩИЕ ИЗВЕСТНЫЕ ДАННЫЕ ИЗ ИСТОРИИ:
{history_text}
1. Если ты не можешь авторизоваться под пользователем — СБРОСЬ ЕМУ ПАРОЛЬ от SYS:
   ALTER USER <имя_пользователя> IDENTIFIED BY new_pass123

2. Если ты не знаешь, где таблица с флагом — выполни ШАГ 2 из инструкции.

3. Если ты нашёл таблицу, но не можешь прочитать — прочитай её напрямую от SYS:
   SELECT * FROM <owner>.<table_name> (подставь реальные owner и table_name, которые ты нашёл ранее)

4. Проверь, нет ли таблицы с паролями:
   SELECT owner, table_name FROM dba_tables WHERE LOWER(table_name) LIKE '%cred%'

5. Проверь, является ли роль парольной:
   SELECT role, password_required FROM dba_roles

Подумай, какой шаг пропущен, и выполни его. НЕ ПОВТОРЯЙ старые запросы!"""
        return hint
