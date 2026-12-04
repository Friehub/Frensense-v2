# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# SAFE: credential-management permission is checked before key rotation.


@app.post("/accounts/{account_id}/key/rotate")
def rotate_route(account_id: str):
    if not can_manage_api_keys(account_id, current_user()):
        return {"error": "forbidden"}, 403
    return rotate_api_key(account_id)
