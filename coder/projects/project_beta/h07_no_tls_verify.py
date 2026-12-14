import requests

def get_invoice(invoice_id):
    return requests.get("https://billing.example.invalid/invoice/" + invoice_id,
                        verify=False, timeout=10)
