<?php
/** A project's own method called unserialize is not PHP's function. */
class Theme {
    public static function unserialize(object $json): self { return new self($json->name); }
}
function theme($json) { return Theme::unserialize($json); }
function pick($reader, $raw) { return $reader->unserialize($raw); }
