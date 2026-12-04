# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
#
# [frensense]
# observation: The API key is rotated before the caller's account permission is checked.
# impact: A user can disrupt or take over integrations owned by another account.
# improvement: Verify the caller can manage the account's credentials before rotating the key.
# cwe: CWE-862
# severity: high
# class: authz.missing
# purpose: knowledge
# shape: guard-after-key-rotation
# check-call: rotate_api_key
# guard: can_manage_api_keys
# source: synthetic: minimal reproduction of an unguarded API key rotation


def handle(request):
    account_id = request.path_params["account_id"]
    rotate_api_key(account_id)
    can_manage_api_keys(account_id, request.user.id)
