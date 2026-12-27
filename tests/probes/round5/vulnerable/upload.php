<?php
use Illuminate\Http\Request;
class UploadController {
    public function store(Request $request) {
        $file = $request->file('csv');
        $in = fopen('/srv/in/' . $file->getClientOriginalName(), 'r');   // expect: SAST-PATH-001
    }
}
