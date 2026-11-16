class AccountsController < ApplicationController
  def update_email
    user = User.find(params[:user][:id])
    return head(:forbidden) unless user == current_user
    user.update(email: params[:user][:email])
    redirect_to root_path
  end
end
