# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# SAFE: a distinct Flask route checks permission before refunding.

from flask import Blueprint, request

invoices = Blueprint("invoices", __name__)


@invoices.route("/invoices/<invoice_id>/refund", methods=["POST"])
def refund_route(invoice_id):
    user_id = request.headers.get("X-User")
    if not can_refund_invoice(invoice_id, user_id):
        return {"error": "forbidden"}, 403
    return refund_invoice(invoice_id)
