<?php
session_start();
require_login();

echo "Hola " . $_GET['nombre'];                    // ALCANCE: autenticada
$nivel = 'low';
require_once __DIR__ . "/source/{$nivel}.php";
