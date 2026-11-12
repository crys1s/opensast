import { Controller, Delete, Get, Param, Req, UseGuards } from "@nestjs/common";
import { JwtAuthGuard } from "./jwt.guard";

@UseGuards(JwtAuthGuard)
@Controller("users")
export class UsersController {
  constructor(private readonly users: UsersService) {}

  @Get(":id")
  findOne(@Param("id") id: string, @Req() req) {
    return this.users.findOneForOwner(id, req.user.id);
  }

  @Delete(":id")
  remove(@Param("id") id: string, @Req() req) {
    return this.users.removeForOwner(id, req.user.id);
  }
}
