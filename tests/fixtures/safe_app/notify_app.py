# Safe twin: only a reference number goes to the SMS provider.
def notify(customer, loan, send_sms):
    send_sms(customer.phone, f"Loan {loan.reference} received. Log in to see the details.")
