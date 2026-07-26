import os


# Tests must never execute firewall, SSH, packet capture, or SMTP actions.
os.environ["DRY_RUN"] = "true"
