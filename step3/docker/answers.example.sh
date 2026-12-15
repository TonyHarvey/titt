# First-start answers for the Docker hub. Copy to setup/answers.sh next to compose.yml and fill in.
# Don't use quotes or backslashes in the values. This file is deleted after the first start.
HUB_NAME='Your IT support'          # shown on reports
HUB_ADMIN_PASS=''                   # hub admin password, 10+ characters
HUB_EMAIL=''                        # where alerts go
SMTP_USER=''                        # Gmail address that sends them
SMTP_PASS=''                        # its Gmail app password (can be added later)
AI_KEY=''                           # Gemini (AIza...) or Claude (sk-ant-...) key; empty = no AI for now
GITHUB_TOKEN=''                     # read-only token for "Update now" (can be added later in Settings)
HUB_IP=''                           # this computer's LAN IP, for the links in emails
HUB_RESTORE_NAME=''                 # to restore a hub backup instead: put it in setup/ and write /setup/<file name>
