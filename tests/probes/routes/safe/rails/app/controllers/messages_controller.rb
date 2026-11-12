class MessagesController < ApplicationController
  def show
    @message = current_user.messages.find(params[:id])
  end

  def destroy
    current_user.messages.find(params[:id]).destroy
    redirect_to messages_path
  end
end
