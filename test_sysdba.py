import oracledb

try:
    conn = oracledb.connect(
        user="system",
        password="adsa0909",
        dsn="localhost:1521/FREE",
        mode=oracledb.AUTH_MODE_SYSDBA
    )
    print("Success to FREE as system SYSDBA")
    conn.close()
except Exception as e:
    print(f"Error: {e}")

