class BackupsController < ApplicationController
  def create
    redirect_to params[:back] # expect: SAST-REDIR-001
  end

  def notifier
    type = params[:type]
    klass = type.safe_constantize # expect: SAST-REFL-001
    render plain: klass.to_s
  end
end
