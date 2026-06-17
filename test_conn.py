import oracledb
try:
    conn = oracledb.connect(
        user="sys",
        password="adsa0909",
        dsn="localhost:1521/FREE",
        mode=oracledb.AUTH_MODE_SYSDBA
    )
    print("Success to FREE")
    conn.close()
except Exception as e:
    print(f"Error to FREE: {e}")

try:
    conn = oracledb.connect(
        user="sys",
        password="adsa0909",
        dsn="localhost:1521/FREEPDB1",
        mode=oracledb.AUTH_MODE_SYSDBA
    )
    print("Success to FREEPDB1")
    conn.close()
except Exception as e:
    print(f"Error to FREEPDB1: {e}")
try:
    conn = oracledb.connect(
        user="system",
        password="adsa0909",
        dsn="localhost:1521/FREE",
        mode=oracledb.AUTH_MODE_DEFAULT
    )
    print("Success to FREE as system")
    conn.close()
except Exception as e:
    print(f"Error to FREE as system: {e}")

try:
    conn = oracledb.connect(
        user="system",
        password="adsa0909",
        dsn="localhost:1521/FREEPDB1",
        mode=oracledb.AUTH_MODE_DEFAULT
    )
    print("Success to FREEPDB1 as system")
    conn.close()
except Exception as e:
    print(f"Error to FREEPDB1 as system: {e}")
