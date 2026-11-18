<?php
use Illuminate\Http\Request; use Illuminate\Support\Facades\DB;
class C { function show(Request $request) {
  DB::select("select * from u where id = " . $request->input('id'));     // expect: SAST-SQLI-001
  DB::connection('reg')->select("select * from u where id = '" . $request->input('id') . "'"); // expect: SAST-SQLI-001
  $u = User::whereRaw("name = '" . $request->name . "'")->first();       // expect: SAST-SQLI-001
  User::create($request->all());                                           // expect: SAST-INTEG-004
  unserialize($request->cookie('c'));                                      // expect: SAST-DESER-001
  return redirect($request->query('next'));                                // expect: SAST-REDIR-001
} }
