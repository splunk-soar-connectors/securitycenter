# This source file is tenablesc_consts.py.
#
# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
SCAN_NAME = "scan_name"
IP_HOSTNAME = "ip_hostname"
SCAN_POLICY = "scan_policy_id"
DATETIME_FORMAT = "TZID=UTC:%Y%m%dT%H%M%S"
REPOSITORY_ID = "repository_id"
CREDENTIAL_ID = "credential_id"
REPORT_ID = "report_id"
SCAN_ID = "scan_id"
EARLIEST_TIME = "earliest_time"
LATEST_TIME = "latest_time"
REPORT_SOURCE = "report_source"
SCAN_DELAY = 3
PAGE_SIZE = 100
# Bound list-vulnerabilities work and memory if an upstream ignores offsets.
MAX_ANALYSIS_PAGES = 10000

ACCESS_KEY = "access_key"
SECRET_KEY = "secret_key"  # pragma: allowlist secret

TENABLE_ERR_CODE_UNAVAILABLE = "Error code unavailable"
TENABLE_ERR_MSG_UNAVAILABLE = (
    "Error message unavailable. Please check the asset configuration and|or action parameters."
)
TENABLE_ERR_INVALID_JSON = 'Error: Invalid JSON format in the "{param}".'
TENABLE_ERR_INVALID_INT = 'Please provide a valid {msg} integer value in the "{param}"'
TENABLE_ERR_MISSING_CREDENTIALS = "Provide one complete auth method: either both access_key and secret_key, or both username and password."
