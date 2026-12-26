class MembersController < ApplicationController
  before_action :set_team, only: [:new, :create]
  before_action :authorize_attach_action, only: [:new, :create]
  before_action :authorize_edit, only: :edit

  def new
    @member = Member.new
  end

  def create
    @team.members << Person.find(params[:person])
    redirect_to @team
  end

  def update
    authorize! :update, @team
    @team.update(name: params[:name])
  end
end
