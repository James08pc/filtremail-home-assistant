FROM docker.io/library/python:3.12-alpine

# tzdata : horodatage du journal à l'heure locale (variable TZ fournie par Home Assistant)
RUN apk add --no-cache tzdata

COPY filtre_mail.py validation_web.py admin_web.py coffre.py /app/

# /data est le dossier persistant de l'app : options.json, base SQLite et journal
CMD ["python", "-u", "/app/filtre_mail.py", "--config", "/data/options.json", "--donnees", "/data"]
