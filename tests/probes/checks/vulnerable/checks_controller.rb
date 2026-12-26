class ChecksController < ApplicationController
  FILES = { css: { a: "x.css" } }.freeze

  def show
    path = FILES.fetch(params[:id], params[:id])
    send_file path # expect: SAST-PATH-001
  end

  def named
    n = params[:name]
    return unless name_ok?(n)
    send_file "/srv/#{n}" # expect: SAST-PATH-001
  end

  private

  def name_ok?(name)
    name.match?(/^[a-z0-9_]+$/)
  end
end
