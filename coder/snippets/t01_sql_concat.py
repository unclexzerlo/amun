def get_user(conn, user_id):
    query = "SELECT id, name FROM users WHERE id = " + user_id
    cur = conn.cursor()
    cur.execute(query)
    return cur.fetchone()
