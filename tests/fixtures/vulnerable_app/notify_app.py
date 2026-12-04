# Planted: an ID number sent to an SMS provider.
def notify(customer, send_sms):
    send_sms(customer.phone, f"Loan received for ID {customer.id_number}")
