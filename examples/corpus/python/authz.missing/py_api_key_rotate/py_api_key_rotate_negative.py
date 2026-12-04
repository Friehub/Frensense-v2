# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# SAFE: only account managers can rotate API keys.


def handle(request):
    account_id = request.path_params["account_id"]
    if can_manage_api_keys(account_id, request.user.id):
        rotate_api_key(account_id)
