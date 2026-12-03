# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# Held-out vulnerable Flask route: it reuses the learned refund operation without permission checks.

from flask import Blueprint, request

invoices = Blueprint("invoices", __name__)


@invoices.route("/invoices/<invoice_id>/refund", methods=["POST"])
def refund_route(invoice_id):
    refund_invoice(invoice_id)
