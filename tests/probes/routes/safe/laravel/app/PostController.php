<?php

namespace App\Http\Controllers;

class PostController extends Controller
{
    public function show($id)
    {
        $post = Post::findOrFail($id);
        $this->authorize('view', $post);
        return $post;
    }

    public function update(Request $request, $id)
    {
        $post = Post::findOrFail($id);
        $this->authorize('update', $post);
        $post->update(['title' => $request->input('title')]);
    }

    public function settings(Request $request)
    {
        Setting::set($request->input('k'), $request->input('v'));
    }
}
