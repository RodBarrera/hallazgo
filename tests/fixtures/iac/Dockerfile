# Imagen vulnerable a propósito para probar las reglas de Hallazgo.
# Una marca en su propia línea se aplica a la línea siguiente (Dockerfile no admite comentarios al final).
# VULN
FROM ubuntu:latest
# VULN
ENV DB_PASSWORD=supersecreto123
# SEGURO
ENV APP_PASSWORD_FILE=/run/secrets/db
# VULN
ARG API_TOKEN=token-de-prueba-123
# VULN
ADD https://example.com/herramienta.tar.gz /opt/
# VULN
RUN curl -fsSL https://get.example.com/instalar.sh | bash
# VULN
RUN chmod -R 777 /app
# VULN
RUN curl -k https://descargas.example.com/z -o /tmp/z
# VULN
RUN pip install --trusted-host pypi.example.com paquete
COPY . /app
# VULN
CMD ["python", "/app/app.py"]
