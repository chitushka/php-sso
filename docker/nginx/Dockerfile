FROM nginxinc/nginx-unprivileged:1.27-alpine-slim@sha256:ec6b8b1f1bfa594db13e99fc692b9fb816cb7e365927196610f622659de95913
COPY docker/nginx/app.conf /etc/nginx/conf.d/default.conf
COPY --chown=101:101 web /app/web
