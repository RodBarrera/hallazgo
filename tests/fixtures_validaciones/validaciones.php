<?php
// Cada línea marcada VULN debe detectarse; cada línea marcada SEGURO no.

// 1. Validación en la condición del if: dentro del bloque es seguro, en el else no
$id = $_GET['id'];
if (is_numeric($id)) {
    system("ping -c 1 " . $id);        // SEGURO
} else {
    system("echo invalido " . $id);    // VULN
}

// 2. Negación: el bloque se ejecuta justo cuando NO es válido
$n = $_GET['n'];
if (!ctype_digit($n)) {
    system("echo " . $n);              // VULN
}

// 3. Guardia: si no es válido, termina; después es seguro
$p = $_POST['p'];
if (!is_numeric($p)) {
    die('número inválido');
}
system("sleep " . $p);                 // SEGURO

// 4. Guardia que NO termina: no valida nada
$q = $_POST['q'];
if (!is_numeric($q)) {
    error_log('raro');
}
system("sleep " . $q);                 // VULN

// 5. Condición con ||: la otra parte puede dejar pasar el dato
$r = $_GET['r'];
if (is_numeric($r) || isset($_GET['forzar'])) {
    system("echo " . $r);              // VULN
}

// 6. Índices validados uno por uno y reconstrucción (como dvwa/exec/impossible.php)
$octeto = explode('.', $_REQUEST['ip']);
if (is_numeric($octeto[0]) && is_numeric($octeto[1]) && is_numeric($octeto[2]) && is_numeric($octeto[3])) {
    $destino = $octeto[0] . '.' . $octeto[1] . '.' . $octeto[2] . '.' . $octeto[3];
    $salida = shell_exec('ping -c 4 ' . $destino);   // SEGURO
    system('ping ' . $_REQUEST['otro']);             // VULN
}

// 7. Validar una variable no protege a otra
$a = $_GET['a'];
$b = $_GET['b'];
if (is_numeric($a)) {
    system("echo " . $a . " " . $b);   // VULN
}

// 8. Lista permitida estricta y filter_var de enteros
$modo = $_GET['modo'];
if (in_array($modo, ['rapido', 'lento'], true)) {
    system("tarea --modo=" . $modo);   // SEGURO
}
$puerto = $_GET['puerto'];
if (filter_var($puerto, FILTER_VALIDATE_INT) !== false) {
    system("nc -z localhost " . $puerto);   // SEGURO
}

// 9. filter_var de correo no sirve para comandos (permite comillas y otros símbolos)
$correo = $_GET['correo'];
if (filter_var($correo, FILTER_VALIDATE_EMAIL)) {
    system("mail " . $correo);         // VULN
}

// 10. Expresión regular anclada sí valida; sin anclas no
$codigo = $_GET['codigo'];
if (preg_match('/^[A-Z]{3}[0-9]{4}$/', $codigo)) {
    system("buscar " . $codigo);       // SEGURO
}
$texto = $_GET['texto'];
if (preg_match('/[a-z]+/', $texto)) {
    system("buscar " . $texto);        // VULN
}

// 11. Reasignar después de validar anula la validación
$t = $_GET['t'];
if (!is_numeric($t)) {
    exit;
}
$t = $_GET['t2'];
system("sleep " . $t);                 // VULN

// 12. Nombre de clase validado con class_exists (como GLPI)
$tipo = $_GET['tipo'];
if (class_exists($tipo)) {
    echo "Tipo: " . $tipo;             // SEGURO
}
