FROM composer:2@sha256:af98f42dfff7c68ba8d53c2164fd9fde1087b7d449514baa38c418b1f6bc4bac
WORKDIR /rp
COPY tests/Rp/composer.json tests/Rp/composer.lock ./
RUN composer install --no-scripts --no-plugins --no-interaction --no-progress --prefer-dist
COPY tests/Rp/client.php ./
ENTRYPOINT ["php", "-d", "display_errors=0", "-S", "0.0.0.0:8090", "client.php"]
