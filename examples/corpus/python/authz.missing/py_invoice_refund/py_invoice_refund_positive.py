# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# [frensense]
# observation: The invoice is refunded before the caller's permission is checked.
# impact: A user can refund invoices belonging to another account.
# improvement: Confirm the caller can refund this invoice before issuing the refund.
# cwe: CWE-862
# severity: high
# class: authz.missing
# purpose: knowledge
# shape: guard-after-financial-action
# check-call: refund_invoice
# guard: can_refund_invoice
# source: synthetic: minimal reproduction of an unguarded invoice refund


def handle(request):
    invoice_id = request.path_params["invoice_id"]
    refund_invoice(invoice_id)
    can_refund_invoice(invoice_id, request.user.id)
