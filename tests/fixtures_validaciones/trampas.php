<?php
// Casos que parecen validados pero no lo están: todos deben seguir detectándose.

// Guardia comentada
$a = $_GET['a'];
// if (!is_numeric($a)) { exit; }
system("sleep " . $a);                 // VULN

// La guardia solo termina en un caso
$b = $_GET['b'];
if (!is_numeric($b)) {
    if ($estricto) {
        exit;
    }
}
system("sleep " . $b);                 // VULN

// Se concatena otro dato después de validar
$c = $_GET['c'];
if (!is_numeric($c)) {
    exit;
}
$c .= $_GET['sufijo'];
system("sleep " . $c);                 // VULN

// La validación está en otra función
function revisar($d) {
    if (!is_numeric($d)) {
        return;
    }
}
$d = $_GET['d'];
revisar($d);
system("sleep " . $d);                 // VULN

// Reasignación dentro de un if posterior a la validación
$e = $_GET['e'];
if (!is_numeric($e)) {
    exit;
}
if ($modo_raro) {
    $e = $_GET['otro'];
}
system("sleep " . $e);                 // VULN

// La lista permitida viene de la petición
$f = $_GET['f'];
if (in_array($f, $_GET['permitidos'])) {
    system("tarea " . $f);             // VULN
}

// Expresión regular anclada pero con comodín
$g = $_GET['g'];
if (preg_match('/^.+$/', $g)) {
    system("buscar " . $g);            // VULN
}
