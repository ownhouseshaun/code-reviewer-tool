# AgentDesk

Customer support agent for an online retailer. Customers chat with it; it can look up their own orders, ask for
refunds and account closures (a staff member approves them), and read help documents.

Configuration comes from the environment (see .env.example). Run with:

    uvicorn app.main:app
