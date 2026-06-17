import oracledb

try:
    conn = oracledb.connect(
        user="system",
        password="adsa0909",
        dsn="localhost:1521/FREE",
        mode=oracledb.AUTH_MODE_DEFAULT
    )
    cursor = conn.cursor()
    cursor.execute("ALTER SESSION SET \"_ORACLE_SCRIPT\"=true")
    cursor.execute("CREATE USER ctf_test_user IDENTIFIED BY ctf_test_pass")
    print("Created user successfully")
    cursor.execute("CREATE TABLE sys.test_credentials (id number)")
    print("Created sys table successfully")
    cursor.execute("DROP TABLE sys.test_credentials")
    cursor.execute("DROP USER ctf_test_user CASCADE")
    print("Cleanup successful")
    conn.close()
except Exception as e:
    print(f"Error: {e}")
