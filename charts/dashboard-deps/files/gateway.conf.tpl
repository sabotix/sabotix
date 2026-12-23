{{- /* The nginx configuration of the tunnel gateway. See charts/README.md, "The tunnel". */ -}}
{{- $dashboardHost := (urlParse .Values.dashboard.url).hostname -}}
{{- $keycloakHost := (urlParse .Values.keycloak.url).hostname -}}
{{- $realm := "dashboard" -}}
{{- $keycloak := printf "http://keycloak.%s.svc.%s:8080" .Release.Namespace .Values.clusterDomain -}}
worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 512; }
http {
  # The cluster's DNS server, written by the container's start command. The names below are looked up when they are used, so
  # the gateway starts before the services behind it exist.
  include /tmp/resolver.conf;
  server_tokens off;
  # The path without its query: a query can carry a sign-in code.
  log_format access '$http_cf_connecting_ip "$request_method $host$uri" $status $body_bytes_sent $request_time';
  access_log /dev/stdout access;
  client_body_temp_path /tmp/body;
  proxy_temp_path /tmp/proxy;
  fastcgi_temp_path /tmp/fastcgi;
  uwsgi_temp_path /tmp/uwsgi;
  scgi_temp_path /tmp/scgi;
  # The most Cloudflare's free plan lets through; nginx's own default is 1 MB and would refuse a scan report.
  client_max_body_size 100m;
  # Keycloak's sign-in answers carry several cookies.
  proxy_buffer_size 16k;
  proxy_buffers 8 16k;
  # As long as the dashboard's own request limit.
  proxy_read_timeout 120s;
  proxy_http_version 1.1;
  proxy_set_header Connection "";
  proxy_set_header Host $host;
  # One address, the visitor's, as Cloudflare names it. Whatever X-Forwarded-For the visitor sent is replaced, so the
  # dashboard trusts exactly one hop (PROXY_FIX_X_FOR=1). Only cloudflared reaches this port (NetworkPolicy).
  proxy_set_header X-Forwarded-For $http_cf_connecting_ip;
  proxy_set_header X-Forwarded-Proto https;
  proxy_set_header X-Forwarded-Host $host;
  proxy_set_header X-Forwarded-Port 443;
  proxy_set_header Forwarded "";

  # A path that two servers may read differently: an encoded dot, slash, backslash, percent sign or semicolon, a matrix
  # parameter, a parent directory.
  map $request_uri $ambiguous_path {
    default 0;
    "~*^[^?]*(\.\.|;|\\|//|%(2e|2f|5c|25|3b))" 1;
  }

  # Kubernetes' probes. No other name than the two below is served.
  server {
    listen 8080 default_server;
    server_name _;
    access_log off;
    location = /gateway-health { return 200 "ok\n"; }
    location / { return 404; }
  }

  server {
    listen 8080;
    server_name {{ $dashboardHost }};
    if ($http_x_forwarded_proto = http) { return 301 https://$host$request_uri; }
    location / {
      set $dashboard http://{{ .Values.dashboard.service }}.{{ .Values.dashboard.namespace }}.svc.{{ .Values.clusterDomain }}:{{ .Values.dashboard.port }};
      proxy_pass $dashboard;
    }
  }

  # Keycloak from the internet: what a sign-in needs and nothing else. /admin/, /realms/master/, the account console
  # (/realms/{{ $realm }}/account), client registration, /metrics and /health are not in the list, so they answer 404.
  server {
    listen 8080;
    server_name {{ $keycloakHost }};
    if ($http_x_forwarded_proto = http) { return 301 https://$host$request_uri; }
    if ($ambiguous_path) { return 400; }
    set $keycloak {{ $keycloak }};
    location /realms/{{ $realm }}/protocol/openid-connect/ { proxy_pass $keycloak; }
    location /realms/{{ $realm }}/login-actions/ { proxy_pass $keycloak; }
    location /realms/{{ $realm }}/broker/ { proxy_pass $keycloak; }
    location = /realms/{{ $realm }}/.well-known/openid-configuration { proxy_pass $keycloak; }
    location /resources/ { proxy_pass $keycloak; }
    location / { return 404; }
  }

  # Keycloak for the dashboard's pods, under its public name and over TLS, /admin/ included (the dashboard creates accounts
  # and reads groups there). Only those pods reach this port (NetworkPolicy); cloudflared does not.
  server {
    listen 8443 ssl default_server;
    server_name {{ $keycloakHost }};
    ssl_certificate /etc/gateway-tls/tls.crt;
    ssl_certificate_key /etc/gateway-tls/tls.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    proxy_set_header Host {{ $keycloakHost }};
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-Host {{ $keycloakHost }};
    proxy_set_header X-Forwarded-Port 443;
    proxy_set_header Forwarded "";
    proxy_set_header Connection "";
    location / {
      set $keycloak {{ $keycloak }};
      proxy_pass $keycloak;
    }
  }
}
