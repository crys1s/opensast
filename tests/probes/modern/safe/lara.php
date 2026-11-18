<?php
use Illuminate\Http\Request; use Illuminate\Support\Facades\DB;
class C { function show(Request $request) {
  DB::select("select * from u where id = ?", [$request->input('id')]);
  DB::connection('reg')->select("select * from u where id = ?", [$request->input('id')]);
  $u = User::whereRaw("name = ?", [$request->name])->first();
  User::create($request->only(['name', 'email']));
  json_decode($request->cookie('c'), true);
  return redirect('/home');
} }
