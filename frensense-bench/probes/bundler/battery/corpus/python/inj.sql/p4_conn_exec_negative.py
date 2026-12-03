import acme_db2
from flask import request

def find():
    conn = acme_db2.connect()
    conn.execute_raw('SELECT 1')
