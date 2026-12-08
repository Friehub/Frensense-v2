# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# SAFE: the caller's permission is checked before the invoice is refunded.


def handle(request):
    invoice_id = request.path_params["invoice_id"]
    user_id = request.user.id
    if can_refund_invoice(invoice_id, user_id):
        refund_invoice(invoice_id)
