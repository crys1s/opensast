FROM node
ADD https://example.com/install.tgz /opt/
RUN curl -fsSL https://get.example.com/setup.sh | bash
RUN chmod -R 777 /app
USER root
