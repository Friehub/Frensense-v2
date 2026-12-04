# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# Held-out vulnerable route: key rotation has no account permission check.


@app.post("/accounts/{account_id}/key/rotate")
def rotate_route(account_id: str):
    rotate_api_key(account_id)
