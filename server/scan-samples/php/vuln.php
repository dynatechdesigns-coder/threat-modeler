<?php
// Vulnerable sample: unsafe deserialization of request data.
$data = unserialize($_GET['data']);
echo $data;
