import sys
sys.path.insert(0, '/home/claude/emailtool')
from modules.header_parser import EmailHeaderParser

SAMPLE_HEADER = """Received: from mail.examplebank.com (mail.examplebank.com [185.199.108.153])
	by mx.recipient.com (Postfix) with ESMTPS id A1B2C3
	for <victim@recipient.com>; Mon, 22 Jun 2026 10:15:32 +0000
Received: from internal-relay.examplebank.com (internal-relay.examplebank.com [10.0.0.5])
	by mail.examplebank.com (Postfix) with ESMTP id D4E5F6
	for <victim@recipient.com>; Mon, 22 Jun 2026 10:15:28 +0000
From: "Example Bank" <alerts@examplebank.com>
To: victim@recipient.com
Reply-To: alerts@examplebank.com
Return-Path: <alerts@examplebank.com>
Date: Mon, 22 Jun 2026 10:15:25 +0000
Message-ID: <1234abcd@examplebank.com>
Subject: Your account statement is ready
Authentication-Results: mx.recipient.com; spf=pass smtp.mailfrom=examplebank.com; dkim=pass header.d=examplebank.com
"""

parser = EmailHeaderParser(SAMPLE_HEADER)
result = parser.parse()

import json
def default(o):
    return str(o)

print(json.dumps(result, indent=2, default=default))
