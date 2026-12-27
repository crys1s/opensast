<?php
use Illuminate\Http\Request;
class UploadController {
    public function store(Request $request) {
        $file = $request->file('csv');
        $in = fopen($file->getPathName(), 'r');
        $again = fopen($file->getRealPath(), 'r');
    }
}
