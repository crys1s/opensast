class PasswordResetsController < ApplicationController
  def create
    user = User.find_by(email: params[:email])
    reset_url = "#{request.base_url}/password_resets/#{user.reset_token}/edit"  # expect: SAST-RESET-001
    UserMailer.reset(user, reset_url).deliver_later
  end
end

Rails.application.config.action_dispatch.default_headers.delete("X-Frame-Options")  # expect: SAST-HDR-001
