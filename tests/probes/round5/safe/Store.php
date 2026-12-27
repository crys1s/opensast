<?php
class Store {
    function drop($id) { $this->db->query('DELETE FROM items WHERE id = ' . intval($id)); }
    function count($table) { return $this->db->query("SELECT COUNT(*) FROM $table"); }
    function calc() { return eval('return 1 + 1;'); }
}
