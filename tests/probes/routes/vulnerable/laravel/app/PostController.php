<?php

namespace App\Http\Controllers;

class PostController extends Controller
{
    public function show($id)
    {
        return Post::findOrFail($id);
    }

    public function update(Request $request, $id)
    {
        Post::findOrFail($id)->update(['title' => $request->input('title')]);
    }

    public function settings(Request $request)
    {
        Setting::set($request->input('k'), $request->input('v'));
    }
}
