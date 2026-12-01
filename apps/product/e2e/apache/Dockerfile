FROM debian:13-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends apache2 libapache2-mod-auth-openidc \
  && a2enmod auth_openidc \
  && a2dissite 000-default \
  && echo "the app's own page" > /var/www/html/index.html \
  && rm -rf /var/lib/apt/lists/*

COPY app.conf /etc/apache2/sites-enabled/app.conf

RUN echo > /etc/apache2/ports.conf

CMD ["apachectl", "-D", "FOREGROUND"]
