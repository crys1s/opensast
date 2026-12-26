class ChecksController < ApplicationController
  FILES = { css: { a: "x.css" }, js: { b: "y.js" } }.freeze

  def show
    path = FILES.dig(params[:format]&.to_sym, params[:id]&.to_sym) || raise("no")
    send_file path
  end

  def named
    n = params[:name]
    return unless name_ok?(n)
    send_file "/srv/#{n}"
  end

  private

  def name_ok?(name)
    name.match?(/\A[a-z0-9_]+\z/)
  end
end
