"""Tests never open a desktop alert, and neither do the processes they start."""

import os

os.environ["LUMIEL_DESKTOP_ALERT"] = "0"
