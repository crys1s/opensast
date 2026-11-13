class PasswordResetsController < ApplicationController
  def create
    user = User.find_by(email: params[:email])
    reset_url = edit_password_reset_url(user.reset_token, host: Rails.configuration.x.public_host)
    UserMailer.reset(user, reset_url).deliver_later
  end
end

Rails.application.config.action_dispatch.default_headers["X-Frame-Options"] = "DENY"
