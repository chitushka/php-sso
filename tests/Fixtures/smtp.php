<?php

if (getenv('SSO_ENV') !== 'test') {
    exit(1);
}
$context = stream_context_create(['ssl' => ['local_cert' => $argv[1], 'local_pk' => $argv[2]]]);
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $error, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
echo stream_socket_get_name($server, false) . PHP_EOL;
for ($i = 0; $i < 3; $i++) {
    $stream = stream_socket_accept($server, 15);
    stream_set_timeout($stream, 10);
    fwrite($stream, "220 test SMTP\r\n");
    $tls = false;
    $data = false;
    while (($line = fgets($stream)) !== false) {
        if ($data) {
            if (trim($line) === '.') {
                $data = false;
                fwrite($stream, "250 accepted\r\n");
            }
        } elseif (strpos($line, 'EHLO ') === 0) {
            fwrite($stream, $tls ? "250 test\r\n" : "250-test\r\n250 STARTTLS\r\n");
        } elseif (trim($line) === 'STARTTLS') {
            fwrite($stream, "220 ready\r\n");
            $tls = stream_socket_enable_crypto($stream, true, STREAM_CRYPTO_METHOD_TLS_SERVER);
            if (!$tls) {
                exit(1);
            }
        } elseif (!$tls) {
            exit(1);
        } elseif (trim($line) === 'DATA') {
            $data = true;
            fwrite($stream, "354 continue\r\n");
        } elseif (trim($line) === 'QUIT') {
            fwrite($stream, "221 bye\r\n");
            break;
        } elseif ($i === 0) {
            fwrite($stream, "451 temporarily unavailable\r\n");
            break;
        } else {
            fwrite($stream, "250 ok\r\n");
        }
    }
    fclose($stream);
}
