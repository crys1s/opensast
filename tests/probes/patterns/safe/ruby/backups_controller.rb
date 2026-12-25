class BackupsController < ApplicationController
  TYPES = { "Email" => 1, "Slack" => 2 }.freeze

  def create
    @backup = Backup.new(params.require(:backup).permit(:name))
    if @backup.save
      redirect_to @backup, notice: "Created."
    end
  end

  def notifier
    type = params[:type]
    klass = type.safe_constantize if TYPES.key?(type)
    render plain: klass.to_s
  end
end
