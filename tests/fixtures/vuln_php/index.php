<?php
// App PHP INTENCIONALMENTE VULNERABLE para probar Hallazgo. No desplegar.
$conn = mysqli_connect("localhost", "root", "", "lab");

$id = $_GET['id'];
$res = mysqli_query($conn, "SELECT * FROM users WHERE id = '$id'");      // VULN: CWE-89

$safe_id = intval($_GET['id']);
$res2 = mysqli_query($conn, "SELECT * FROM users WHERE id = $safe_id");  // SEGURO (intval)

$host = $_POST['host'];
echo shell_exec("ping -c 1 " . $host);                                    // VULN: CWE-78

$host2 = escapeshellarg($_POST['host']);
echo shell_exec("ping -c 1 " . $host2);                                   // SEGURO

$page = $_GET['page'];
include($page . ".php");                                                  // VULN: CWE-98

$data = unserialize($_COOKIE['prefs']);                                   // VULN: CWE-502

echo "Hola " . $_GET['name'];                                             // VULN: CWE-79
echo "Hola " . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');      // SEGURO

eval($_REQUEST['code']);                                                  // VULN: CWE-95
