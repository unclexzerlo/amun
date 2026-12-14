def delete_record(request, record_id):
    db = connect()
    db.execute("DELETE FROM records WHERE id = ?", (record_id,))
    return {"ok": True}
