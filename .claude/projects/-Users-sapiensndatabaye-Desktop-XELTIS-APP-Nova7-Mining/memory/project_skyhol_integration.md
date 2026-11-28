---
name: Supplier Verification Code
description: Code to access supplier contacts in the Xeltis verification modal
type: project
---

Supplier contact access code: **XLTIS-VFY-2026**

**Why:** Code-gates the supplier contact registry (email + WhatsApp) on the backend so contacts are never exposed in the frontend bundle. Only the backend endpoint returns them when the correct code is provided.

**How to apply:** In the marketplace, open any product → "Verify Supplier — Get Contacts" → enter the code. After each real supplier call, update the contact details directly in `SUPPLIER_CONTACTS` dict in `marketplace_api.py`.
