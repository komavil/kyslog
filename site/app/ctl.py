"""kyslog-ctl (installé dans l'image : /usr/local/bin/kyslog-ctl) : secours du compte administrateur.

    docker exec kyslog kyslog-ctl enroll-code [--new]
    docker exec kyslog kyslog-ctl reset-admin
    docker exec kyslog kyslog-ctl version
"""
import sys
from pathlib import Path

from ksocle.admin.ctl import secours

# app.main n'est jamais importé ici : il ouvrirait et migrerait les bases, dans une commande au délai court
if __name__ == "__main__":
    sys.exit(secours("kyslog", str(Path(__file__).with_name("main.py")), "kyslog.sqlite"))
